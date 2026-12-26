#include "TopologyBuilder.h"
#include <QSet>
namespace netraxis {
Result<TopologyGraph> TopologyBuilder::host(const WorkspaceContext &context, const PlatformSnapshot &s) {
    TopologyGraph g;
    g.id = QUuid::createUuid();
    g.workspaceId = context.workspaceId;
    g.environmentSignature = context.environmentSignature;
    g.networkGeneration = context.generation;
    g.capturedAt = QDateTime::currentDateTimeUtc();
    if (!s.interfaces.observations || s.interfaces.observations->size() > 256)
        return Result<TopologyGraph>::failure(
            {ErrorCode::Unsupported,
             "Native interface observations are unavailable or exceed the graph limit.", false, "topology"});
    QMap<QUuid, QUuid> interfaces;
    QSet<QUuid> hosts;
    for (const auto &o : *s.interfaces.observations) {
        if (!o.value.validate() || !o.evidence.validate() || o.evidence.freshness() != Freshness::Fresh ||
            o.evidence.kind != EvidenceKind::Observed)
            continue;
        const auto &i = o.value;
        auto hostId = topologyId(g.workspaceId, "host/" + i.hostId.toString());
        if (!hosts.contains(i.hostId)) {
            TopologyNode n;
            n.id = hostId;
            n.subjectId = i.hostId;
            n.label = "This host";
            n.platform = s.capabilities.platform.name;
            n.evidence = {o.evidence};
            g.nodes << n;
            hosts << i.hostId;
        }
        TopologyNode n;
        n.id = topologyId(g.workspaceId, "interface/" + i.id.toString());
        n.subjectId = i.id;
        n.kind = i.kind == InterfaceKind::Tunnel ? TopologyNodeKind::Vpn : TopologyNodeKind::Interface;
        n.label = i.name.isEmpty() ? i.nativeId : i.name;
        n.platform = s.capabilities.platform.name;
        n.evidence = {o.evidence};
        for (const auto &a : i.addresses)
            if (a.address && a.validate())
                n.addresses << TopologyAddress{a.address->text(), a.prefix, "local"};
        g.nodes << n;
        interfaces.insert(i.id, n.id);
        TopologyEdge e;
        e.id = topologyId(g.workspaceId, "attachment/" + i.id.toString());
        e.from = hostId;
        e.to = n.id;
        e.basis = TopologyBasis::Confirmed;
        e.reason = "Native interface attached to this host; attachment does not imply link or Internet "
                   "reachability.";
        e.evidence = {o.evidence};
        g.edges << e;
    }
    if (s.routes.observations && s.routes.observations->size() <= 2048)
        for (const auto &o : *s.routes.observations) {
            const auto &r = o.value;
            if (!r.validate() || !r.destination || !r.gateway || !interfaces.contains(r.interfaceId) ||
                !o.evidence.validate() || o.evidence.freshness() != Freshness::Fresh ||
                o.evidence.kind != EvidenceKind::Observed)
                continue;
            auto id =
                topologyId(g.workspaceId, "gateway/" + r.interfaceId.toString() + "/" + r.gateway->text());
            if (!g.node(id)) {
                TopologyNode n;
                n.id = id;
                n.subjectId = r.id;
                n.kind = TopologyNodeKind::Gateway;
                n.label = r.gateway->text();
                n.addresses = {{r.gateway->text(), r.gateway->bits(), "gateway"}};
                n.evidence = {o.evidence};
                g.nodes << n;
            }
            TopologyEdge e;
            e.id = topologyId(g.workspaceId, "route/" + r.id.toString());
            e.from = interfaces.value(r.interfaceId);
            e.to = id;
            e.kind = TopologyEdgeKind::DefaultGateway;
            e.basis = TopologyBasis::Confirmed;
            e.reason = "Native route " + r.destination->text() + "; metric " +
                       (r.metric ? QString::number(*r.metric) : "unknown") + "; table " + r.nativeTable +
                       ". Gateway responsiveness is untested.";
            e.evidence = {o.evidence};
            g.edges << e;
        }
    if (!s.routes.observations)
        g.limitations << "Routes unavailable; no gateway path can be selected.";
    g.limitations << "Policy routing, VPN routing and equal-cost routes require destination-specific "
                     "interpretation; this graph is a snapshot.";
    auto v = g.validate();
    return v ? Result<TopologyGraph>::success(g) : Result<TopologyGraph>::failure(v.error());
}
} // namespace netraxis
