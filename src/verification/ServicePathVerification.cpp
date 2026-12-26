#include "ServicePathVerification.h"
#include "VerificationGraph.h"
#include <QJsonArray>
namespace netraxis {
Result<DiagnosticRun> verifyServicePaths(const ListeningService &service, const PlatformSnapshot &snapshot,
                                         const ProbeSpec &limits, const TaskContext &task) {
    auto valid = limits.validate();
    if (!valid)
        return Result<DiagnosticRun>::failure(valid.error());
    valid = service.validate();
    if (!valid)
        return Result<DiagnosticRun>::failure(valid.error());
    DiagnosticRun run;
    run.context = limits.context;
    run.startedAt = QDateTime::currentDateTimeUtc();
    auto local = probeResult(limits, ProbeKind::ServiceLocal, "Local listener binding and transport probe");
    bool ownHost = false;
    if (snapshot.interfaces.observations)
        for (const auto &i : *snapshot.interfaces.observations)
            if (i.value.hostId == service.hostId && i.evidence.freshness() == Freshness::Fresh)
                ownHost = true;
    auto localTargets = localServiceReachability(service, snapshot);
    std::optional<ServiceProbeTarget> target;
    for (const auto &t : localTargets.targets) {
        auto ip = IpAddress::parse(t.address);
        if (ip && ip.value().isV4() != limits.ipv6) {
            target = t;
            break;
        }
    }
    if (!ownHost)
        finishProbe(local, ProbeOutcome::Skipped,
                    "This service is not established as a listener on the current local host.");
    else if (!target)
        finishProbe(local, ProbeOutcome::Inconclusive,
                    "No fresh local target for this family. Unknown dual-stack behavior is not treated as a "
                    "failed listener.");
    else {
        auto spec = limits;
        spec.target = target->address;
        spec.port = target->port;
        spec.kind = target->transport == Transport::Tcp ? ProbeKind::Tcp : ProbeKind::Udp;
        spec.sourceAddress.clear();
        spec.interfaceId = {};
        local = target->transport == Transport::Tcp ? verifyTcp(spec, task) : verifyUdp(spec, task);
        local.kind = ProbeKind::ServiceLocal;
        local.method = "Local service · " + local.method;
    }
    auto node = [&](const char *key) { return QUuid::createUuidV5(limits.id, key); };
    local.metrics.insert("service", service.id.toString());
    local.metrics.insert("graphNode", node("service-local").toString());
    local.metrics.insert("graphLabel", "Local service transport");
    local.metrics.insert("dependencies", QJsonArray{});
    run.results << local;
    auto lan = probeResult(limits, ProbeKind::ServiceLan,
                           "Native LAN prerequisites; independent LAN client required");
    auto prerequisites = lanServiceReachability(service, snapshot);
    QJsonArray addresses;
    for (const auto &t : prerequisites.targets)
        addresses << QJsonObject{
            {"address", t.address}, {"port", t.port}, {"interface", t.interfaceId.toString()}};
    lan.metrics = {
        {"service", service.id.toString()},
        {"candidateTargets", addresses},
        {"localSelfProbeOutcome", probeOutcomeName(local.outcome)},
        {"independentLanObserver", false},
        {"graphNode", node("service-lan").toString()},
        {"graphLabel", "LAN client path"},
        {"dependencies", QJsonArray{QJsonObject{{"node", node("service-local").toString()},
                                                {"policy", int(DependencyPolicy::UnlessFailed)}}}}};
    bool loopbackOnly = true;
    for (const auto &e : service.listeners)
        loopbackOnly &= e.fresh() && e.binding == ListenerBinding::Loopback;
    if (!ownHost || local.outcome == ProbeOutcome::Failed || local.outcome == ProbeOutcome::Skipped) {
        lan.evidence.kind = EvidenceKind::Inferred;
        finishProbe(lan, ProbeOutcome::Skipped,
                    "Local prerequisites did not permit a LAN verification stage.");
    } else if (loopbackOnly)
        finishProbe(
            lan, ProbeOutcome::Failed,
            "All current listener bindings are loopback-only; LAN clients cannot address those bindings.");
    else
        finishProbe(lan, ProbeOutcome::Inconclusive,
                    "Candidate LAN bindings and firewall prerequisites are listed. A connection from this "
                    "same host would not establish access from a separate LAN client.");
    lan.details += prerequisites.reasons;
    run.results << lan;
    auto external =
        probeResult(limits, ProbeKind::ServiceExternal, "Independent external observer capability check");
    external.metrics = {{"service", service.id.toString()},
                        {"independentExternalObserver", false},
                        {"graphNode", node("service-external").toString()},
                        {"graphLabel", "External ingress"},
                        {"dependencies", QJsonArray{}}};
    finishProbe(external, ProbeOutcome::Unsupported,
                "This build has no authenticated independent external observer connection. A same-host "
                "public-address or "
                "hairpin connection is never treated as Internet ingress verification.",
                Error{ErrorCode::Unsupported, "Independent external vantage is unavailable.", false,
                      "service_verification"});
    run.results << external;
    run.completedAt = QDateTime::currentDateTimeUtc();
    for (const auto &r : run.results)
        if (r.completedAt > run.completedAt)
            run.completedAt = r.completedAt;
    valid = run.validate();
    return valid ? Result<DiagnosticRun>::success(run) : Result<DiagnosticRun>::failure(valid.error());
}
} // namespace netraxis
