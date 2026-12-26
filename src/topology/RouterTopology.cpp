#include "RouterTopology.h"
#include <algorithm>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput,
            "Router topology requires fresh device reports bound to a registered router.", false, "topology"};
}
QStringList list(const QJsonValue &v) {
    QStringList out;
    if (v.isString())
        return v.toString().split(' ', Qt::SkipEmptyParts);
    if (v.isArray())
        for (const auto &x : v.toArray())
            if (x.isString())
                out << x.toString();
    return out;
}
} // namespace
Status RouterTopologyFacts::validate() const {
    if (routerId.isNull() || stableIdentity.size() > 512 || lan.size() > 64 || uplinks.size() > 64 ||
        lanHardwareAddresses.size() > 64 || !evidence.validate() || evidence.subjectId != routerId ||
        evidence.kind != EvidenceKind::DeviceReported || evidence.freshness() != Freshness::Fresh)
        return Status::failure(invalid());
    for (const auto &a : lan)
        if (!a.validate() || a.role != "lan")
            return Status::failure(invalid());
    for (const auto &w : uplinks)
        if (w.interfaceName.isEmpty() || w.interfaceName.size() > 128 || !w.address.validate() ||
            w.address.role != "wan" ||
            (w.gateway &&
             w.gateway->isV4() != (w.address.prefix <= 32 && QHostAddress(w.address.address).protocol() ==
                                                                 QAbstractSocket::IPv4Protocol)))
            return Status::failure(invalid());
    return success();
}
Result<RouterTopologyFacts> RouterTopologyFacts::openWrt(const QUuid &id, const QString &identity,
                                                         const QJsonObject &interfaces,
                                                         const QJsonObject &firewall, const Evidence &e) {
    RouterTopologyFacts f;
    f.routerId = id;
    f.stableIdentity = identity;
    f.evidence = e;
    const auto rows = interfaces.value("interface").toArray();
    if (!interfaces.value("interface").isArray() || rows.size() > 64 ||
        firewall.value("sections").toArray().size() > 2048)
        return Result<RouterTopologyFacts>::failure(invalid());
    for (const auto &row : rows) {
        auto o = row.toObject();
        if (o.value("up") != true)
            continue;
        const auto name = o.value("interface").toString();
        std::optional<IpAddress> gateway;
        for (const auto &r : o.value("route").toArray()) {
            auto route = r.toObject();
            if (route.value("mask").toInt(-1) == 0) {
                auto ip = IpAddress::parse(route.value("nexthop").toString());
                if (ip && ip.value().isV4())
                    gateway = ip.value();
            }
        }
        std::optional<bool> masq;
        for (const auto &z : firewall.value("sections").toArray()) {
            auto zone = z.toObject();
            auto options = zone.value("options").toObject();
            if (zone.value("type") == "zone" && list(options.value("network")).contains(name)) {
                auto m = options.value("masq");
                if (m == "1" || m == true)
                    masq = true;
                else if (m == "0" || m == false)
                    masq = false;
            }
        }
        for (const auto &j : o.value("ipv4-address").toArray()) {
            auto a = j.toObject();
            auto ip = IpAddress::parse(a.value("address").toString());
            int prefix = a.value("mask").toInt(-1);
            if (!ip || !ip.value().isV4() || prefix < 0 || prefix > 32 || ip.value().native().isLoopback())
                continue;
            TopologyAddress address{ip.value().text(), prefix, gateway ? "wan" : "lan"};
            if (gateway)
                f.uplinks << RouterUplink{name, address, gateway, {}, masq};
            else
                f.lan << address;
        }
    }
    auto v = f.validate();
    return v ? Result<RouterTopologyFacts>::success(f) : Result<RouterTopologyFacts>::failure(v.error());
}
Status attachRouterRelationships(TopologyGraph &graph, const QVector<RouterTopologyFacts> &facts) {
    auto g = graph;
    if (facts.size() > 128)
        return Status::failure(invalid());
    for (const auto &f : facts) {
        if (!f.validate())
            return Status::failure(invalid());
        auto id = topologyId(g.workspaceId, "router/" + f.routerId.toString());
        for (auto &n : g.nodes)
            if (n.id == id) {
                n.stableIdentity = f.stableIdentity;
                n.evidence = {f.evidence};
                n.addresses = f.lan;
                for (const auto &w : f.uplinks)
                    if (std::none_of(n.addresses.begin(), n.addresses.end(), [&](const auto &a) {
                            return a.address == w.address.address && a.role == w.address.role;
                        }))
                        n.addresses << w.address;
            }
    }
    for (const auto &child : facts)
        for (const auto &parent : facts) {
            if (child.routerId == parent.routerId)
                continue;
            const auto childId = topologyId(g.workspaceId, "router/" + child.routerId.toString()),
                       parentId = topologyId(g.workspaceId, "router/" + parent.routerId.toString());
            if (!g.node(childId) || !g.node(parentId))
                continue;
            for (const auto &w : child.uplinks)
                for (const auto &lan : parent.lan) {
                    auto subnet = IpSubnet::parse(lan.address + "/" + QString::number(lan.prefix));
                    auto wan = IpAddress::parse(w.address.address);
                    if (!w.gateway || w.gateway->text() != lan.address || !subnet || !wan ||
                        !subnet.value().contains(wan.value()) || wan.value().text() == lan.address)
                        continue;
                    TopologyEdge e;
                    e.id = topologyId(g.workspaceId, "uplink/" + childId.toString() + "/" +
                                                         parentId.toString() + "/" + w.interfaceName);
                    e.from = childId;
                    e.to = parentId;
                    e.kind = TopologyEdgeKind::Uplink;
                    e.basis = TopologyBasis::Inferred;
                    const bool identity = !child.stableIdentity.isEmpty() &&
                                          !parent.stableIdentity.isEmpty() &&
                                          child.stableIdentity != parent.stableIdentity;
                    if (identity && w.gatewayHardwareAddress.size() == 6 &&
                        parent.lanHardwareAddresses.contains(w.gatewayHardwareAddress))
                        e.basis = TopologyBasis::Confirmed;
                    e.reason =
                        e.basis == TopologyBasis::Confirmed
                            ? "Device reports agree on WAN gateway, LAN subnet and gateway hardware identity."
                            : "WAN gateway matches another router LAN address and subnet; physical identity "
                              "remains unconfirmed.";
                    e.evidence = {child.evidence, parent.evidence};
                    if (std::none_of(g.edges.begin(), g.edges.end(),
                                     [&](const auto &v) { return v.id == e.id; }))
                        g.edges << e;
                }
        }
    auto v = g.validate();
    if (v)
        graph = std::move(g);
    return v;
}
} // namespace netraxis
