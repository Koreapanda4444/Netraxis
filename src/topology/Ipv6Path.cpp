#include "Ipv6Path.h"
namespace netraxis {
QVector<Ipv6Path> ipv6RoutedPaths(const PlatformSnapshot &s) {
    QVector<Ipv6Path> out;
    if (!s.interfaces.observations || !s.routes.observations)
        return out;
    for (const auto &i : *s.interfaces.observations)
        if (i.value.operational == true && i.evidence.freshness() == Freshness::Fresh)
            for (const auto &a : i.value.addresses) {
                if (!a.address || a.address->isV4() ||
                    classifyAddress(*a.address) != AddressClass::PublicCandidate || !a.validate() ||
                    (a.validUntil.isValid() && a.validUntil <= QDateTime::currentDateTimeUtc()))
                    continue;
                for (const auto &r : *s.routes.observations)
                    if (r.value.interfaceId == i.value.id && r.value.destination &&
                        !r.value.destination->network().isV4() && r.value.destination->prefix() == 0 &&
                        r.evidence.freshness() == Freshness::Fresh) {
                        Ipv6Path p;
                        p.interfaceId = i.value.id;
                        p.routeId = r.value.id;
                        p.source = a.address->text();
                        if (r.value.gateway)
                            p.gateway = r.value.gateway->text();
                        p.evidence = {i.evidence, r.evidence};
                        p.dependencies = {"Host inbound firewall policy",
                                          "Each upstream router IPv6 forwarding and firewall policy",
                                          "Stable address and prefix lifetimes",
                                          "External IPv6 ingress observation"};
                        out << p;
                    }
            }
    return out;
}
Status attachIpv6Paths(TopologyGraph &graph, const PlatformSnapshot &s) {
    auto g = graph;
    for (const auto &p : ipv6RoutedPaths(s)) {
        auto nic = topologyId(g.workspaceId, "interface/" + p.interfaceId.toString());
        if (!g.node(nic))
            continue;
        TopologyNode n;
        n.id = topologyId(g.workspaceId, "ipv6-upstream/" + p.routeId.toString());
        n.subjectId = p.routeId;
        n.kind = TopologyNodeKind::Internet;
        n.label = "IPv6 routed upstream";
        n.evidence = p.evidence;
        if (!g.node(n.id))
            g.nodes << n;
        TopologyEdge e;
        e.id = topologyId(g.workspaceId, "ipv6-path/" + p.routeId.toString() + "/" + p.source);
        e.from = nic;
        e.to = n.id;
        e.kind = TopologyEdgeKind::RoutedIpv6;
        e.basis = TopologyBasis::Confirmed;
        e.reason = "Global candidate source " + p.source + " and observed IPv6 default route via " +
                   (p.gateway.isEmpty() ? "on-link" : p.gateway) +
                   ". Firewall permissions and Internet reachability are unverified; no NAT requirement is "
                   "inferred.";
        e.evidence = p.evidence;
        g.edges << e;
    }
    auto v = g.validate();
    if (v)
        graph = std::move(g);
    return v;
}
} // namespace netraxis
