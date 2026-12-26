#include "RoutePath.h"
#include <algorithm>
namespace netraxis {
RoutePath selectRoutePath(const PlatformSnapshot &s, const IpAddress &destination, const QUuid &interfaceId,
                          const QString &table) {
    RoutePath path;
    path.destination = destination.text();
    if (!s.routes.observations || !s.interfaces.observations) {
        path.limitations << "Native routes or interfaces unavailable.";
        return path;
    }
    if (s.capabilities.platform.kind == BackendKind::Linux && table.isEmpty()) {
        bool local = destination.native().isLoopback();
        for (const auto &i : *s.interfaces.observations)
            if (i.evidence.freshness() == Freshness::Fresh)
                for (const auto &a : i.value.addresses)
                    if (a.address && *a.address == destination)
                        local = true;
        if (local) {
            path.limitations << "This native inventory covers unicast routes, not Linux local-delivery route "
                                "types; a kernel path lookup is unverified.";
            return path;
        }
    }
    QString policyTable = table;
    bool canonicalPolicy = true, hasPolicy = false;
    if (s.routingRules.observations)
        for (const auto &o : *s.routingRules.observations) {
            const auto &rule = o.value;
            if (rule.family != (destination.isV4() ? 4 : 6))
                continue;
            hasPolicy = true;
            auto src = IpSubnet::parse(rule.source), dst = IpSubnet::parse(rule.destination);
            bool standard = (rule.table == 255 && rule.priority == 0) ||
                            (rule.table == 254 && rule.priority == 32766) ||
                            (rule.table == 253 && rule.priority == 32767);
            canonicalPolicy &= standard && rule.action == "1" && rule.selectors.isEmpty() && src && dst &&
                               src.value().prefix() == 0 && dst.value().prefix() == 0 &&
                               o.evidence.freshness() == Freshness::Fresh;
        }
    if (table.isEmpty() && hasPolicy && canonicalPolicy)
        for (const auto &candidate : {QString("255"), QString("254"), QString("253")}) {
            bool found = false;
            for (const auto &o : *s.routes.observations)
                if (o.value.nativeTable == candidate && o.value.destination &&
                    o.value.destination->contains(destination) && o.evidence.freshness() == Freshness::Fresh)
                    found = true;
            if (found) {
                policyTable = candidate;
                break;
            }
        }
    int longest = -1;
    for (const auto &o : *s.routes.observations) {
        const auto &r = o.value;
        if (!r.validate() || !r.destination || !r.destination->contains(destination) ||
            o.evidence.freshness() != Freshness::Fresh || o.evidence.kind != EvidenceKind::Observed ||
            (!interfaceId.isNull() && r.interfaceId != interfaceId) ||
            (!policyTable.isEmpty() && r.nativeTable != policyTable))
            continue;
        const auto iface = std::find_if(
            s.interfaces.observations->begin(), s.interfaces.observations->end(), [&](const auto &i) {
                return i.value.id == r.interfaceId && i.value.operational == true &&
                       i.evidence.freshness() == Freshness::Fresh;
            });
        if (iface == s.interfaces.observations->end())
            continue;
        int prefix = r.destination->prefix();
        if (prefix < longest)
            continue;
        if (prefix > longest) {
            path.candidates.clear();
            longest = prefix;
        }
        path.candidates << o;
    }
    if (path.candidates.isEmpty()) {
        path.limitations << "No fresh matching route on an operational interface.";
        return path;
    }
    QSet<QString> tables;
    bool allMetrics = true;
    for (const auto &o : path.candidates) {
        tables << o.value.nativeTable;
        allMetrics &= o.value.metric.has_value();
    }
    if (tables.size() > 1) {
        path.limitations << "Matching routes span routing tables; policy selection is unresolved.";
        return path;
    }
    if (hasPolicy && !canonicalPolicy && table.isEmpty()) {
        path.limitations << "Policy routing is present; choose an applicable table after reviewing source "
                            "and policy selectors.";
        return path;
    }
    if (!allMetrics && path.candidates.size() > 1) {
        path.limitations << "A competing route has an unknown metric.";
        return path;
    }
    if (allMetrics) {
        auto metric = (*std::min_element(
                           path.candidates.begin(), path.candidates.end(),
                           [](const auto &a, const auto &b) { return *a.value.metric < *b.value.metric; }))
                          .value.metric;
        path.candidates.erase(std::remove_if(path.candidates.begin(), path.candidates.end(),
                                             [&](const auto &o) { return o.value.metric != metric; }),
                              path.candidates.end());
    }
    if (path.candidates.size() != 1) {
        path.limitations << "Equal-cost routes remain ambiguous.";
        return path;
    }
    path.selected = path.candidates.first();
    for (const auto &i : *s.interfaces.observations)
        if (i.value.id == path.selected->value.interfaceId)
            for (const auto &a : i.value.addresses)
                if (a.address && a.address->isV4() == destination.isV4() &&
                    !a.address->native().isLoopback() && !a.address->native().isLinkLocal()) {
                    if (path.source) {
                        path.source.reset();
                        path.limitations
                            << "Multiple source addresses; native source selection remains unverified.";
                        return path;
                    }
                    path.source = a.address;
                }
    path.limitations << "Route selection uses the observed table and metric; responsiveness and "
                        "source-specific OS policy require a live probe.";
    return path;
}
} // namespace netraxis
