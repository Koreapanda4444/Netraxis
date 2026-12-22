#pragma once
#include "RouterCapabilities.h"
#include <QSet>
#include <QVersionNumber>
namespace netraxis {
struct CapabilityMetadata {
    RouterCapabilityKind kind = RouterCapabilityKind::Connectivity;
    QString operatingSystem;
    QVersionNumber minimumVersion, maximumVersion;
    QStringList protocols;
    QVector<RouterCapabilityKind> dependencies;
    bool requiresAuthentication = false, requiresAdministrator = false;
    QString limitation;
    Status validate() const;
};
struct CapabilityEnvironment {
    QString operatingSystem, protocol;
    QVersionNumber operatingSystemVersion;
    bool authenticated = false, administrator = false;
    QSet<RouterCapabilityKind> available;
};
QStringList unmetPrerequisites(const CapabilityMetadata &metadata, const CapabilityEnvironment &environment);
RouterCapability effectiveCapability(RouterCapability capability, const CapabilityMetadata &metadata,
                                     const CapabilityEnvironment &environment,
                                     const QDateTime &now = QDateTime::currentDateTimeUtc());
} // namespace netraxis
