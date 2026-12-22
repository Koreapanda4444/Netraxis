#include "RouterCapabilities.h"
namespace netraxis {
QVector<RouterCapabilityKind> routerCapabilityKinds() {
    QVector<RouterCapabilityKind> values;
    for (int i = 0; i <= int(RouterCapabilityKind::Backup); ++i)
        values.push_back(RouterCapabilityKind(i));
    return values;
}
QString routerCapabilityName(RouterCapabilityKind kind) {
    switch (kind) {
    case RouterCapabilityKind::Connectivity:
        return "Endpoint connectivity";
    case RouterCapabilityKind::Identity:
        return "Device identity";
    case RouterCapabilityKind::Interfaces:
        return "Interfaces";
    case RouterCapabilityKind::LanDevices:
        return "LAN device inventory";
    case RouterCapabilityKind::DhcpLeases:
        return "DHCP leases";
    case RouterCapabilityKind::DhcpReservations:
        return "DHCP reservations";
    case RouterCapabilityKind::WiFi:
        return "Wi-Fi settings";
    case RouterCapabilityKind::AccessPoints:
        return "Access points";
    case RouterCapabilityKind::Mesh:
        return "Mesh topology";
    case RouterCapabilityKind::Routes:
        return "Routing";
    case RouterCapabilityKind::Dns:
        return "DNS";
    case RouterCapabilityKind::Firewall:
        return "Firewall";
    case RouterCapabilityKind::Nat:
        return "NAT";
    case RouterCapabilityKind::PortMappings:
        return "Port mappings";
    case RouterCapabilityKind::Reboot:
        return "Restart";
    case RouterCapabilityKind::Backup:
        return "Configuration backup";
    }
    return "Unknown";
}
Status RouterCapability::validate(const QUuid &router) const {
    auto invalid = [] {
        return Status::failure({ErrorCode::InvalidInput,
                                "The router capability contradicts its evidence or access level.", false,
                                "router_capability"});
    };
    if (router.isNull() || int(kind) < 0 || int(kind) > int(RouterCapabilityKind::Backup) ||
        int(state.availability) < 0 || int(state.availability) > int(Availability::Unknown) ||
        int(state.verification) < 0 || int(state.verification) > int(Verification::Skipped) ||
        state.reason.size() > 2048 || limitation.size() > 2048 ||
        (state.availability == Availability::ReadOnly && canWrite) ||
        ((state.availability == Availability::Unknown || state.availability == Availability::Unsupported) &&
         (canRead || canWrite)) ||
        ((canRead || canWrite) && !evidence) || (requiresAdministrator && !requiresAuthentication))
        return invalid();
    if (evidence) {
        auto valid = evidence->validate();
        if (!valid)
            return valid;
        if (evidence->subjectId != router ||
            (evidence->kind != EvidenceKind::DeviceReported &&
             !(kind == RouterCapabilityKind::Connectivity && evidence->kind == EvidenceKind::Observed)))
            return invalid();
    }
    return success();
}
QVector<RouterCapability> unknownRouterCapabilities(const QString &reason) {
    QVector<RouterCapability> values;
    for (auto kind : routerCapabilityKinds()) {
        RouterCapability capability;
        capability.kind = kind;
        capability.state = {Availability::Unknown, Verification::Unverified, reason};
        values.push_back(capability);
    }
    return values;
}
} // namespace netraxis
