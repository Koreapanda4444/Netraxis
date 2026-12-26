#include "NetworkDiagnostics.h"
#include "platform/base/NativeEcho.h"
#include <QElapsedTimer>
#include <QJsonArray>
namespace netraxis {
ProbeOutcome probeErrorOutcome(const Error &e) {
    return e.code == ErrorCode::PermissionDenied ? ProbeOutcome::PermissionDenied
           : e.code == ErrorCode::Unsupported    ? ProbeOutcome::Unsupported
           : e.code == ErrorCode::Cancelled      ? ProbeOutcome::Cancelled
                                                 : ProbeOutcome::Inconclusive;
}
const Observation<NetworkInterface> *probeInterface(const ProbeSpec &s, const PlatformSnapshot &snapshot) {
    if (!snapshot.interfaces.observations)
        return nullptr;
    QUuid selected = s.interfaceId;
    if (selected.isNull() && !s.sourceAddress.isEmpty())
        for (const auto &i : *snapshot.interfaces.observations)
            for (const auto &a : i.value.addresses)
                if (a.address && a.address->text() == s.sourceAddress) {
                    if (!selected.isNull() && selected != i.value.id)
                        return nullptr;
                    selected = i.value.id;
                }
    if (selected.isNull()) {
        auto target = IpAddress::parse(s.target);
        if (target) {
            auto path = selectRoutePath(snapshot, target.value());
            if (path.selected)
                selected = path.selected->value.interfaceId;
        }
    }
    for (const auto &i : *snapshot.interfaces.observations)
        if (i.value.id == selected && i.evidence.freshness() == Freshness::Fresh)
            return &i;
    return nullptr;
}
Status validateProbeSource(const ProbeSpec &s, const PlatformSnapshot &snapshot) {
    auto valid = s.validate();
    if (!valid)
        return valid;
    auto target = IpAddress::parse(s.target);
    const auto *i = probeInterface(s, snapshot);
    if (!s.sourceAddress.isEmpty()) {
        if (!i || i->value.operational != true)
            return Status::failure({ErrorCode::Conflict,
                                    "The selected source interface is unavailable or down.", false,
                                    "probe_source"});
        bool assigned = false;
        for (const auto &a : i->value.addresses)
            if (a.address && a.address->text() == s.sourceAddress &&
                (!a.validUntil.isValid() || a.validUntil > QDateTime::currentDateTimeUtc()))
                assigned = true;
        if (!assigned)
            return Status::failure({ErrorCode::Conflict,
                                    "The source address is not currently assigned to the selected interface.",
                                    false, "probe_source"});
    }
    if (target && target.value().isV4() && i)
        for (const auto &a : i->value.addresses)
            if (a.address && a.address->isV4() && a.prefix >= 0 && a.prefix < 31) {
                auto subnet = IpSubnet::parse(a.address->text() + "/" + QString::number(a.prefix));
                if (subnet && subnet.value().contains(target.value())) {
                    quint32 mask = 0xffffffffu >> a.prefix;
                    if ((target.value().native().toIPv4Address() & mask) == mask)
                        return Status::failure({ErrorCode::InvalidInput,
                                                "Directed broadcast probes are not supported.", false,
                                                "probe_source"});
                }
            }
    return success();
}
ProbeResult diagnoseLink(const ProbeSpec &s, const PlatformSnapshot &snapshot) {
    auto r = probeResult(s, ProbeKind::Link, "Native interface link observation");
    const auto *i = probeInterface(s, snapshot);
    if (!i) {
        finishProbe(r, ProbeOutcome::Inconclusive, "No fresh unambiguous selected interface observation.");
        return r;
    }
    r.metrics = {{"interface", i->value.id.toString()},
                 {"nativeInterface", i->value.nativeId},
                 {"sourceEvidence", i->evidence.toJson()}};
    finishProbe(r,
                !i->value.operational.has_value() ? ProbeOutcome::Inconclusive
                : *i->value.operational           ? ProbeOutcome::Passed
                                                  : ProbeOutcome::Failed,
                "Native link state concerns this interface only; upstream connectivity is separate.");
    return r;
}
ProbeResult diagnoseAddress(const ProbeSpec &s, const PlatformSnapshot &snapshot) {
    auto r = probeResult(s, ProbeKind::Address, "Native interface address observation");
    const auto *i = probeInterface(s, snapshot);
    if (!i) {
        finishProbe(r, ProbeOutcome::Inconclusive, "No fresh selected interface address observation.");
        return r;
    }
    QJsonArray addresses;
    bool found = false;
    for (const auto &a : i->value.addresses)
        if (a.address && a.address->isV4() != s.ipv6 &&
            (!a.validUntil.isValid() || a.validUntil > QDateTime::currentDateTimeUtc())) {
            addresses << a.address->text();
            if (s.sourceAddress.isEmpty() || s.sourceAddress == a.address->text())
                found = true;
        }
    r.metrics = {{"addresses", addresses}, {"sourceEvidence", i->evidence.toJson()}};
    finishProbe(r, found ? ProbeOutcome::Passed : ProbeOutcome::Failed,
                found ? "A current local source address is assigned; a remote response remains unverified."
                      : "The requested address family or selected source is absent from this interface.");
    return r;
}
ProbeResult diagnoseRoute(const ProbeSpec &s, const PlatformSnapshot &snapshot) {
    auto r = probeResult(s, ProbeKind::Route, "Native longest-prefix and route-metric analysis");
    auto target = IpAddress::parse(s.target);
    if (!target) {
        finishProbe(r, ProbeOutcome::Inconclusive, "A numeric destination is needed for route analysis.");
        return r;
    }
    auto path = selectRoutePath(snapshot, target.value(), s.interfaceId);
    r.details = path.limitations;
    r.metrics.insert("candidateCount", path.candidates.size());
    if (path.selected) {
        const auto &route = path.selected->value;
        r.metrics.insert("interface", route.interfaceId.toString());
        r.metrics.insert("gateway", route.gateway ? route.gateway->text() : QString{});
        r.metrics.insert("sourceEvidence", path.selected->evidence.toJson());
        finishProbe(r, ProbeOutcome::Passed,
                    "A destination-specific native route is observed; packet delivery is not yet measured.");
    } else
        finishProbe(r,
                    snapshot.routes.observations && snapshot.routes.observations->isEmpty() &&
                            snapshot.routes.state.verification == Verification::Healthy
                        ? ProbeOutcome::Failed
                        : ProbeOutcome::Inconclusive,
                    "No unique supported route selection can be established from current native data.");
    return r;
}
ProbeResult diagnoseGateway(const ProbeSpec &s, const PlatformSnapshot &snapshot, const TaskContext &t) {
    auto r = probeResult(s, ProbeKind::Gateway, "Source-bound native ICMP gateway echo");
    auto target = IpAddress::parse(s.target);
    if (!target) {
        finishProbe(r, ProbeOutcome::Inconclusive, "Select a numeric destination to identify its gateway.");
        return r;
    }
    auto path = selectRoutePath(snapshot, target.value(), s.interfaceId);
    if (!path.selected || !path.selected->value.gateway) {
        finishProbe(r, ProbeOutcome::Inconclusive,
                    "Gateway is unresolved or this route is on-link; no gateway echo was sent.");
        return r;
    }
    auto scoped = s;
    scoped.target = path.selected->value.gateway->text();
    scoped.interfaceId = path.selected->value.interfaceId;
    if (scoped.sourceAddress.isEmpty() && path.source)
        scoped.sourceAddress = path.source->text();
    auto valid = validateProbeSource(scoped, snapshot);
    const auto *i = probeInterface(scoped, snapshot);
    bool ok = false;
    quint32 index = i ? i->value.nativeId.toUInt(&ok) : 0;
    auto source = IpAddress::parse(scoped.sourceAddress);
    if (!valid || !source || !ok || !index) {
        finishProbe(r, ProbeOutcome::Inconclusive,
                    "Gateway echo requires a current source address and numeric native interface index.",
                    valid ? std::optional<Error>{} : valid.error());
        return r;
    }
    QElapsedTimer timer;
    timer.start();
    auto echo = nativeEcho(source.value(), *path.selected->value.gateway, index, qMin(2000, s.timeoutMs), t);
    r.elapsedMs = timer.nsecsElapsed() / 1000000.0;
    r.target = scoped.target;
    r.metrics.insert("routeDestination", s.target);
    r.source = scoped.sourceAddress;
    if (!echo) {
        finishProbe(r, probeErrorOutcome(echo.error()), "The native gateway echo could not be measured.",
                    echo.error());
        return r;
    }
    r.samples = {
        {echo.value().outcome == EchoOutcome::Responded ? ProbeOutcome::Passed : ProbeOutcome::Inconclusive,
         echo.value().roundTripMs, echo.value().detail}};
    finishProbe(
        r, echo.value().outcome == EchoOutcome::Responded ? ProbeOutcome::Passed : ProbeOutcome::Inconclusive,
        echo.value().outcome == EchoOutcome::Responded
            ? "A source-bound echo reply from the selected gateway was observed."
            : "No gateway echo reply was observed. Filtering or rate limiting does not establish a failed "
              "link.");
    return r;
}
} // namespace netraxis
