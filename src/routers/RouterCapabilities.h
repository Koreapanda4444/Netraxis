#pragma once
#include "domain/Evidence.h"
namespace netraxis {
enum class RouterCapabilityKind {
    Connectivity,
    Identity,
    Interfaces,
    LanDevices,
    DhcpLeases,
    DhcpReservations,
    WiFi,
    AccessPoints,
    Mesh,
    Routes,
    Dns,
    Firewall,
    Nat,
    PortMappings,
    Reboot,
    Backup
};
struct RouterCapability {
    RouterCapabilityKind kind = RouterCapabilityKind::Connectivity;
    FeatureState state;
    bool canRead = false, canWrite = false;
    bool requiresAuthentication = false, requiresAdministrator = false;
    QString limitation;
    std::optional<Evidence> evidence;
    Status validate(const QUuid &router) const;
};
QVector<RouterCapabilityKind> routerCapabilityKinds();
QString routerCapabilityName(RouterCapabilityKind kind);
QVector<RouterCapability> unknownRouterCapabilities(const QString &reason);
} // namespace netraxis
