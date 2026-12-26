#include "RouterMappingPlan.h"
#include <QJsonArray>
#include <QRegularExpression>
namespace netraxis {
namespace {
Error invalid(const QString &s) { return {ErrorCode::Conflict, s, false, "mapping_plan"}; }
QStringList strings(const QJsonValue &v) {
    QStringList out;
    if (v.isArray())
        for (const auto &a : v.toArray())
            out << a.toString();
    else
        out = v.toString().split(' ', Qt::SkipEmptyParts);
    return out;
}
QString zoneFor(const QJsonObject &firewall, const QString &interface) {
    QStringList zones;
    for (const auto &j : firewall.value("sections").toArray()) {
        auto o = j.toObject(), options = o.value("options").toObject();
        if (o.value("type") == "zone" && strings(options.value("network")).contains(interface))
            zones << options.value("name").toString();
    }
    return zones.size() == 1 ? zones[0] : QString{};
}
} // namespace
Result<RouterMappingContext> openWrtMappingContext(const RouterTopologyFacts &facts,
                                                   const RouterProbeReport &report,
                                                   const QJsonObject &interfaces, const QJsonObject &firewall,
                                                   const QString &internal) {
    if (!facts.validate() || facts.uplinks.size() != 1 || !report.validate(facts.routerId))
        return Result<RouterMappingContext>::failure(
            invalid("Fresh router topology and capabilities are required."));
    auto target = IpAddress::parse(internal);
    if (!target || !target.value().isV4())
        return Result<RouterMappingContext>::failure(invalid("Select a concrete IPv4 target."));
    RouterMappingContext c;
    c.router = facts;
    c.capabilities = report;
    c.inventory.complete = true;
    c.inventoryEvidence = facts.evidence;
    c.sourceZone = zoneFor(firewall, facts.uplinks[0].interfaceName);
    QStringList destinations;
    for (const auto &j : interfaces.value("interface").toArray()) {
        auto o = j.toObject();
        if (o.value("up") != true || o.value("interface").toString() == facts.uplinks[0].interfaceName)
            continue;
        for (const auto &a : o.value("ipv4-address").toArray()) {
            auto ip = a.toObject();
            auto subnet = IpSubnet::parse(ip.value("address").toString() + "/" +
                                          QString::number(ip.value("mask").toInt(-1)));
            if (subnet && subnet.value().contains(target.value()) &&
                ip.value("address").toString() != internal)
                destinations << zoneFor(firewall, o.value("interface").toString());
        }
    }
    destinations.removeDuplicates();
    if (destinations.size() == 1)
        c.destinationZone = destinations[0];
    if (c.sourceZone.isEmpty() || c.destinationZone.isEmpty() || c.sourceZone == c.destinationZone)
        return Result<RouterMappingContext>::failure(invalid(
            "Source and destination firewall zones cannot be uniquely linked to reported interfaces."));
    if (firewall.value("configuration") != "firewall" || !firewall.value("sections").isArray() ||
        firewall.value("sections").toArray().size() > 2048)
        return Result<RouterMappingContext>::failure(
            invalid("Complete documented firewall configuration is required."));
    for (const auto &j : firewall.value("sections").toArray()) {
        auto section = j.toObject();
        if (section.value("type") != "redirect")
            continue;
        auto o = section.value("options").toObject();
        if (o.value("enabled") == "0")
            continue;
        bool ok = false;
        int external = o.value("src_dport").toString().toInt(&ok);
        int internalPort = o.value("dest_port").toString().toInt();
        auto protocols = strings(o.value("proto"));
        if (!ok || external < 1 || external > 65535 || internalPort < 1 || internalPort > 65535 ||
            protocols.isEmpty()) {
            c.inventory.complete = false;
            continue;
        }
        for (const auto &proto : protocols) {
            if (proto != "tcp" && proto != "udp") {
                c.inventory.complete = false;
                continue;
            }
            MappingEntry e;
            e.spec.transport = proto == "tcp" ? Transport::Tcp : Transport::Udp;
            e.spec.externalPort = quint16(external);
            e.spec.internalPort = quint16(internalPort);
            e.internalAddress = o.value("dest_ip").toString();
            e.description = o.value("name").toString();
            c.inventory.entries << e;
        }
    }
    if (!c.inventory.complete)
        c.inventory.limitation = "An existing redirect has an unsupported port or protocol expression; "
                                 "conflict detection is incomplete.";
    return Result<RouterMappingContext>::success(c);
}
static Result<PlannedSetting> mappingHop(const ServicePublishIntent &i, const QString &target,
                                         quint16 internalPort, const RouterMappingContext &c) {
    auto valid = i.validate();
    if (!valid)
        return Result<PlannedSetting>::failure(valid.error());
    auto parsed = IpAddress::parse(target);
    if (!parsed || !internalPort)
        return Result<PlannedSetting>::failure(invalid("Invalid next-hop mapping target."));
    auto ip = parsed.value();
    if (i.scope != ServicePathScope::Internet || !ip.isV4() || !c.router.validate() ||
        c.router.uplinks.size() != 1 || c.router.uplinks[0].masquerade != true ||
        !routerWriteAvailable(c.capabilities, RouterCapabilityKind::PortMappings, c.router.routerId))
        return Result<PlannedSetting>::failure(
            invalid("This router has no current supported IPv4 port-mapping write contract."));
    if (!c.inventory.complete || !c.inventoryEvidence.validate() ||
        c.inventoryEvidence.subjectId != c.router.routerId ||
        c.inventoryEvidence.kind != EvidenceKind::DeviceReported ||
        c.inventoryEvidence.freshness() != Freshness::Fresh)
        return Result<PlannedSetting>::failure(
            invalid("A fresh complete mapping inventory is required to reject conflicts."));
    if (i.allowedPeers.size() != 1 || i.allowedPeers[0].text() != "0.0.0.0/0")
        return Result<PlannedSetting>::failure(
            invalid("This mapping contract cannot enforce a restricted remote peer scope; automatic "
                    "publication is blocked."));
    bool onLan = false;
    for (const auto &a : c.router.lan) {
        auto subnet = IpSubnet::parse(a.address + "/" + QString::number(a.prefix));
        if (subnet && subnet.value().contains(ip) && a.address != target)
            onLan = true;
    }
    if (!onLan || c.sourceZone.isEmpty() || c.destinationZone.isEmpty() || c.sourceZone == c.destinationZone)
        return Result<PlannedSetting>::failure(
            invalid("The mapping target and firewall zones are not corroborated by router LAN reports."));
    for (const auto &e : c.inventory.entries)
        if (e.enabled && e.spec.transport == i.transport && e.spec.externalPort == i.externalPort)
            return Result<PlannedSetting>::failure(invalid(
                "The requested external port already has a configured mapping; it will not be overwritten."));
    PlannedSetting step;
    step.id = QUuid::createUuid();
    step.ownerId = i.id;
    step.deviceId = c.router.routerId;
    step.kind = SettingKind::PortMapping;
    step.description = "Forward " + QString(i.transport == Transport::Tcp ? "TCP " : "UDP ") +
                       QString::number(i.externalPort) + " to " + target + ":" +
                       QString::number(internalPort);
    step.desired = {{"targetAddress", target},
                    {"internalPort", internalPort},
                    {"externalPort", i.externalPort},
                    {"transport", int(i.transport)},
                    {"sourceZone", c.sourceZone},
                    {"destinationZone", c.destinationZone},
                    {"name", "Netraxis " + i.id.toString(QUuid::WithoutBraces)}};
    step.risks = {"This is a persistent router mapping and needs explicit approval; router configuration "
                  "readback does not prove Internet ingress."};
    return Result<PlannedSetting>::success(step);
}
Result<PlannedSetting> planSingleRouterMapping(const ServicePublishIntent &i, const ListeningService &s,
                                               const RouterMappingContext &c) {
    auto v = i.validateFor(s);
    if (!v)
        return Result<PlannedSetting>::failure(v.error());
    if (c.router.routerId != i.firstRouterId)
        return Result<PlannedSetting>::failure(invalid("Select the first router on the service path."));
    quint16 port = 0;
    for (const auto &e : s.listeners)
        if (e.id == i.endpointId)
            port = e.port;
    return mappingHop(i, i.targetAddress, port, c);
}
Result<QVector<PlannedSetting>> planMultiRouterMappings(const ServicePublishIntent &i,
                                                        const ListeningService &s, const RouterChain &chain,
                                                        const QMap<QUuid, RouterMappingContext> &contexts) {
    auto valid = i.validateFor(s);
    if (!valid)
        return Result<QVector<PlannedSetting>>::failure(valid.error());
    if (!chain.publishablePath() || chain.hops.first().routerId != i.firstRouterId || chain.hops.size() > 128)
        return Result<QVector<PlannedSetting>>::failure(
            invalid("Every upstream relationship must be confirmed before planning a mapping chain."));
    QVector<PlannedSetting> steps;
    QString target = i.targetAddress;
    quint16 port = 0;
    for (const auto &e : s.listeners)
        if (e.id == i.endpointId)
            port = e.port;
    for (const auto &hop : chain.hops) {
        auto found = contexts.constFind(hop.routerId);
        if (found == contexts.cend() || found->router.stableIdentity != hop.stableIdentity ||
            found->router.uplinks.size() != 1 ||
            found->router.uplinks[0].address.address != hop.uplinks[0].address.address)
            return Result<QVector<PlannedSetting>>::failure(
                invalid("A managed hop is missing a matching fresh mapping context."));
        auto step = mappingHop(i, target, port, found.value());
        if (!step)
            return Result<QVector<PlannedSetting>>::failure(step.error());
        steps << step.value();
        target = hop.uplinks[0].address.address;
        port = i.externalPort;
    }
    return Result<QVector<PlannedSetting>>::success(steps);
}
} // namespace netraxis
