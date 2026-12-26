#include "NatTopology.h"
#include <QSet>
namespace netraxis {
RouterChain traceRouterChain(const TopologyGraph &g, const QVector<RouterTopologyFacts> &facts,
                             const QUuid &first) {
    RouterChain chain;
    if (!g.validate() || first.isNull() || facts.size() > 128) {
        chain.uncertainties << "No valid graph or first router.";
        return chain;
    }
    QSet<QUuid> visited;
    QSet<QString> identities;
    QUuid current = first;
    bool confirmed = true;
    while (!current.isNull()) {
        if (visited.contains(current)) {
            chain.uncertainties << "Router cycle detected.";
            break;
        }
        visited << current;
        const RouterTopologyFacts *fact = nullptr;
        for (const auto &f : facts)
            if (f.routerId == current) {
                if (fact) {
                    chain.uncertainties << "Duplicate router facts.";
                    return chain;
                }
                fact = &f;
            }
        if (!fact || !fact->validate()) {
            chain.uncertainties << "Missing or stale managed router report.";
            break;
        }
        if (fact->stableIdentity.isEmpty() || identities.contains(fact->stableIdentity)) {
            chain.uncertainties << "Router identity is missing or duplicated.";
            break;
        }
        identities << fact->stableIdentity;
        if (fact->uplinks.size() != 1) {
            chain.uncertainties << "Multiple or missing WAN interfaces require explicit path selection.";
            break;
        }
        chain.hops << *fact;
        const auto &w = fact->uplinks[0];
        if (w.masquerade == true)
            ++chain.configuredNatCount;
        else if (!w.masquerade.has_value())
            chain.uncertainties << "NAT configuration is unknown on " + w.interfaceName;
        auto node = topologyId(g.workspaceId, "router/" + current.toString());
        QVector<TopologyEdge> next;
        for (const auto &e : g.edges)
            if (e.from == node && e.kind == TopologyEdgeKind::Uplink)
                next << e;
        if (next.size() > 1) {
            chain.uncertainties << "Ambiguous upstream router relationships.";
            break;
        }
        if (next.isEmpty()) {
            auto ip = IpAddress::parse(w.address.address);
            chain.terminalPublicCandidate =
                ip && classifyAddress(ip.value()) == AddressClass::PublicCandidate;
            if (!chain.terminalPublicCandidate)
                chain.uncertainties
                    << "Upstream network is non-public or unknown; unmanaged translation may exist.";
            break;
        }
        if (!next[0].confirmed()) {
            confirmed = false;
            chain.uncertainties << "An upstream relationship remains inferred.";
        }
        auto parent = g.node(next[0].to);
        if (!parent || parent->kind != TopologyNodeKind::Router) {
            chain.uncertainties << "Upstream endpoint is not a managed router.";
            break;
        }
        current = parent->subjectId;
    }
    chain.relationshipsConfirmed = confirmed && chain.uncertainties.isEmpty();
    return chain;
}
QVector<DoubleNatFinding> detectDoubleNat(const TopologyGraph &g, const QVector<RouterTopologyFacts> &facts) {
    QVector<DoubleNatFinding> out;
    if (!g.validate())
        return out;
    for (const auto &e : g.edges)
        if (e.kind == TopologyEdgeKind::Uplink) {
            const auto *a = g.node(e.from);
            const auto *b = g.node(e.to);
            if (!a || !b || a->kind != TopologyNodeKind::Router || b->kind != TopologyNodeKind::Router)
                continue;
            const RouterTopologyFacts *inner = nullptr, *outer = nullptr;
            for (const auto &f : facts)
                if (f.validate()) {
                    if (f.routerId == a->subjectId)
                        inner = &f;
                    if (f.routerId == b->subjectId)
                        outer = &f;
                }
            if (!inner || !outer || inner->uplinks.size() != 1 || outer->uplinks.size() != 1 ||
                inner->uplinks[0].masquerade != true || outer->uplinks[0].masquerade != true)
                continue;
            DoubleNatFinding finding;
            finding.innerRouter = inner->routerId;
            finding.outerRouter = outer->routerId;
            finding.validated = e.confirmed() && a->fresh() && b->fresh() &&
                                !inner->stableIdentity.isEmpty() && !outer->stableIdentity.isEmpty() &&
                                inner->stableIdentity != outer->stableIdentity;
            finding.explanation =
                finding.validated
                    ? "Two distinct managed routers report configured masquerading and a corroborated uplink "
                      "relationship. Per-flow translation remains unmeasured."
                    : "Possible double NAT: both devices report masquerading, but their physical "
                      "relationship or identity is unconfirmed.";
            finding.evidence = e.evidence;
            finding.evidence << inner->evidence << outer->evidence;
            out << finding;
        }
    return out;
}
AddressClass classifyAddress(const IpAddress &ip) {
    auto in = [&](const char *cidr) {
        auto subnet = IpSubnet::parse(cidr);
        return subnet && subnet.value().contains(ip);
    };
    // IANA special-purpose registries; conservative candidates are never a reachability proof.
    if (ip.isV4()) {
        if (in("10.0.0.0/8") || in("172.16.0.0/12") || in("192.168.0.0/16"))
            return AddressClass::Private;
        if (in("100.64.0.0/10"))
            return AddressClass::Shared;
        for (const char *cidr :
             {"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
              "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"})
            if (in(cidr))
                return AddressClass::Special;
    } else {
        if (in("fc00::/7"))
            return AddressClass::Private;
        if (!in("2000::/3") || in("2001::/23") || in("2001:db8::/32") || in("2002::/16") || in("3fff::/20"))
            return AddressClass::Special;
    }
    return AddressClass::PublicCandidate;
}
QVector<NatBoundary> natBoundaries(const QVector<RouterTopologyFacts> &facts) {
    QVector<NatBoundary> out;
    for (const auto &f : facts)
        if (f.validate())
            for (const auto &w : f.uplinks) {
                auto outside = IpAddress::parse(w.address.address);
                if (!outside || !outside.value().isV4())
                    continue;
                for (const auto &lan : f.lan) {
                    auto inside = IpAddress::parse(lan.address);
                    if (!inside || !inside.value().isV4())
                        continue;
                    NatBoundary n;
                    n.routerId = f.routerId;
                    n.interfaceName = w.interfaceName;
                    n.insideAddress = lan.address;
                    n.outsideAddress = w.address.address;
                    n.configuredMasquerade = w.masquerade;
                    n.evidence = f.evidence;
                    n.basis = w.masquerade.has_value() ? TopologyBasis::Configured : TopologyBasis::Inferred;
                    n.reason = w.masquerade == true
                                   ? "Device reports IPv4 masquerading configured on this uplink; "
                                     "translation of a particular flow is unmeasured."
                               : w.masquerade == false ? "Device reports masquerading disabled on this "
                                                         "uplink; other translation mechanisms are unknown."
                                                       : "Distinct LAN/WAN addresses suggest a routing "
                                                         "boundary; NAT configuration is unknown.";
                    out << n;
                }
            }
    return out;
}
} // namespace netraxis
