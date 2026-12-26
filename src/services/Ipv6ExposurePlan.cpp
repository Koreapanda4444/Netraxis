#include "Ipv6ExposurePlan.h"
namespace netraxis {
Ipv6ExposurePlan planIpv6Exposure(const ServicePublishIntent &i, const ListeningService &s,
                                  const PlatformSnapshot &snapshot, const QVector<Ipv6FirewallHop> &hops) {
    Ipv6ExposurePlan out;
    auto valid = i.validateFor(s);
    auto ip = IpAddress::parse(i.targetAddress);
    if (!valid || !ip || ip.value().isV4() || classifyAddress(ip.value()) != AddressClass::PublicCandidate) {
        out.blockers << "IPv6 publication requires a fresh global candidate listener address.";
        return out;
    }
    quint16 port = 0;
    for (const auto &e : s.listeners)
        if (e.id == i.endpointId)
            port = e.port;
    if (i.externalPort != port) {
        out.blockers << "IPv6 routed exposure does not translate ports; use the listening port.";
        return out;
    }
    bool routed = false;
    for (const auto &p : ipv6RoutedPaths(snapshot))
        if (p.interfaceId == i.interfaceId && p.source == i.targetAddress)
            routed = true;
    if (!routed) {
        out.blockers << "No fresh IPv6 default route for the selected global address.";
        return out;
    }
    if (hops.isEmpty() || hops.size() > 128) {
        out.blockers << "Control of every upstream IPv6 forwarding firewall must be established explicitly.";
        return out;
    }
    for (const auto &hop : hops) {
        if (hop.sourceZone.isEmpty() || hop.destinationZone.isEmpty() ||
            hop.sourceZone == hop.destinationZone || !hop.forwardingEvidence.validate() ||
            hop.forwardingEvidence.kind != EvidenceKind::DeviceReported ||
            hop.forwardingEvidence.subjectId != hop.routerId ||
            hop.forwardingEvidence.freshness() != Freshness::Fresh ||
            !routerWriteAvailable(hop.capabilities, RouterCapabilityKind::Firewall, hop.routerId)) {
            out.blockers << "An IPv6 forwarding firewall is unsupported or unverified.";
            continue;
        }
        const RouterSettingSchema *schema = nullptr;
        for (const auto &candidate : hop.capabilities.schemas)
            if (candidate.id == hop.schemaId && candidate.capability == RouterCapabilityKind::Firewall)
                schema = &candidate;
        bool family = false, address = false, prefix = false;
        if (schema)
            for (const auto &f : schema->fields) {
                family |= f.id == "family" && f.type == RouterFieldType::Choice && f.choices.contains("ipv6");
                address |= f.id == "ip" && f.type == RouterFieldType::IpAddress;
                prefix |= f.id == "source_prefix" && f.type == RouterFieldType::Subnet;
            }
        if (!family || !address || !prefix) {
            out.blockers << "The adapter has no explicit IPv6 destination and peer-prefix firewall write "
                            "schema. IPv4 schemas are never reused.";
            continue;
        }
        for (const auto &peer : i.allowedPeers) {
            PlannedSetting step;
            step.id = QUuid::createUuid();
            step.ownerId = i.id;
            step.deviceId = hop.routerId;
            step.kind = SettingKind::RouterFirewall;
            step.description =
                "Allow routed IPv6 " + i.targetAddress + ":" + QString::number(port) + " from " + peer.text();
            step.desired = {{"schemaId", hop.schemaId},
                            {"schemaRevision", schema->revision},
                            {"family", "ipv6"},
                            {"targetAddress", i.targetAddress},
                            {"port", port},
                            {"transport", int(i.transport)},
                            {"sourcePrefix", peer.text()},
                            {"sourceZone", hop.sourceZone},
                            {"destinationZone", hop.destinationZone},
                            {"name", "Netraxis " + i.id.toString(QUuid::WithoutBraces)}};
            step.risks = {"Global IPv6 exposure is controlled by forwarding firewalls; prefix lifetimes and "
                          "external ingress still require verification."};
            out.rules << step;
        }
    }
    if (!out.blockers.isEmpty())
        out.rules.clear();
    out.warnings
        << "IPv6 is a routed path with explicit firewall rules; no address or port translation is planned.";
    return out;
}
} // namespace netraxis
