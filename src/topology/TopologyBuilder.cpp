#include "TopologyBuilder.h"
#include <QSet>
#include <algorithm>
namespace netraxis {
Status TopologyBuilder::devices(TopologyGraph &graph, const QVector<LanDeviceObservation> &devices,
                                const QVector<AccessPointRecord> &aps) {
    auto g = graph;
    if (devices.size() > 512 || !validateAccessPointTopology(aps, g.workspaceId))
        return Status::failure(
            {ErrorCode::InvalidInput, "Invalid device or access point collection.", false, "topology"});
    for (const auto &d : devices) {
        if (!d.validate() || d.workspaceId != g.workspaceId || d.localHost)
            continue;
        TopologyNode n;
        n.id = topologyId(g.workspaceId, "device/" + d.deviceId.toString());
        n.subjectId = d.deviceId;
        n.kind = TopologyNodeKind::Device;
        n.label = d.hardwareAddress.isEmpty() ? "Observed device"
                                              : QString::fromLatin1(d.hardwareAddress.toHex(':'));
        for (const auto &a : d.addresses)
            if (a.address && a.evidence.freshness() == Freshness::Fresh && n.evidence.size() < 16) {
                TopologyAddress address{a.address->text(), a.address->bits(), "lan"};
                if (std::none_of(n.addresses.begin(), n.addresses.end(),
                                 [&](const auto &v) { return v.address == address.address; }))
                    n.addresses << address;
                n.evidence << a.evidence;
            }
        if (n.evidence.isEmpty() || g.node(n.id))
            continue;
        for (const auto &i : g.nodes)
            if (i.subjectId == d.interfaceId &&
                (i.kind == TopologyNodeKind::Interface || i.kind == TopologyNodeKind::Vpn)) {
                TopologyEdge e;
                e.id = topologyId(g.workspaceId, "neighbor/" + n.id.toString());
                e.from = i.id;
                e.to = n.id;
                e.kind = TopologyEdgeKind::Neighbor;
                e.basis = TopologyBasis::Inferred;
                e.reason = "Observed address facts on this interface; DHCP and neighbor caches do not prove "
                           "current reachability or physical adjacency.";
                e.evidence = n.evidence;
                g.edges << e;
                break;
            }
        g.nodes << n;
    }
    for (const auto &a : aps) {
        if (a.evidence.freshness() != Freshness::Fresh)
            continue;
        TopologyNode n;
        n.id = topologyId(g.workspaceId, "ap/" + a.id.toString());
        n.subjectId = a.id;
        n.kind = TopologyNodeKind::AccessPoint;
        n.label = QString::fromUtf8(a.ssid.toHex()) + " / " + QString::fromLatin1(a.bssid.toHex(':'));
        n.platform = a.manufacturer;
        n.evidence = {a.evidence};
        if (g.node(n.id))
            continue;
        auto router = topologyId(g.workspaceId, "router/" + a.routerId.toString());
        if (g.node(router)) {
            TopologyEdge e;
            e.id = topologyId(g.workspaceId, "ap-owner/" + a.id.toString());
            e.from = router;
            e.to = n.id;
            e.kind = TopologyEdgeKind::ConfiguredEndpoint;
            e.basis = TopologyBasis::Configured;
            e.reason = "Access point reported by this router; mesh role " + accessPointRoleName(a.role) +
                       ". Radio reachability untested.";
            e.evidence = {a.evidence};
            g.edges << e;
        }
        g.nodes << n;
    }
    auto v = g.validate();
    if (v)
        graph = std::move(g);
    return v;
}
Status TopologyBuilder::routers(TopologyGraph &graph, const QVector<RouterProfile> &profiles) {
    auto g = graph;
    if (profiles.size() > 128)
        return Status::failure({ErrorCode::InvalidInput, "Too many router profiles.", false, "topology"});
    for (const auto &p : profiles) {
        if (!p.validate())
            return Status::failure(
                {ErrorCode::InvalidInput, "Invalid linked router profile.", false, "topology"});
        auto id = topologyId(g.workspaceId, "router/" + p.id.toString());
        if (g.node(id))
            continue;
        Evidence proof;
        proof.id = QUuid::createUuid();
        proof.subjectId = p.id;
        proof.kind = EvidenceKind::UserDefined;
        proof.source = "Registered router profile";
        proof.authority = "Workspace link";
        proof.observedAt = g.capturedAt;
        proof.capability = Availability::Unknown;
        TopologyNode n;
        n.id = id;
        n.subjectId = p.id;
        n.kind = TopologyNodeKind::Router;
        n.label = p.name;
        n.platform = p.adapterId;
        n.evidence = {proof};
        auto ip = IpAddress::parse(p.endpoint.host());
        if (ip)
            n.addresses = {{ip.value().text(), ip.value().bits(), "configured"}};
        QVector<TopologyEdge> links;
        if (ip)
            for (const auto &gateway : g.nodes)
                if (gateway.kind == TopologyNodeKind::Gateway && gateway.fresh())
                    for (const auto &a : gateway.addresses)
                        if (a.address == ip.value().text()) {
                            TopologyEdge e;
                            e.id = topologyId(g.workspaceId, "profile-gateway/" + p.id.toString() + "/" +
                                                                 gateway.id.toString());
                            e.from = gateway.id;
                            e.to = n.id;
                            e.kind = TopologyEdgeKind::ConfiguredEndpoint;
                            e.basis = TopologyBasis::Inferred;
                            e.reason = "Configured management address matches an observed gateway. Address "
                                       "equality does not establish device identity or accessibility.";
                            e.evidence = gateway.evidence;
                            e.evidence << proof;
                            links << e;
                        }
        g.nodes << n;
        g.edges += links;
    }
    auto valid = g.validate();
    if (valid)
        graph = std::move(g);
    return valid;
}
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
