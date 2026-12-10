#pragma once
#include "LinuxBus.h"
#include <QtDBus/QDBusMetaType>
namespace netraxis {
using NetworkManagerSettings = QMap<QString, QVariantMap>;
QDBusArgument &operator<<(QDBusArgument &argument, const NetworkManagerSettings &settings);
const QDBusArgument &operator>>(const QDBusArgument &argument, NetworkManagerSettings &settings);
class LinuxPlatform;
Result<PlatformChangeValue> networkManagerConfiguration(LinuxPlatform &platform, const QString &id,
                                                        const TaskContext &context);
Status networkManagerApply(LinuxPlatform &platform, const PlatformChange &change,
                           const PrivilegePermit &permit, const TaskContext &context);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::NetworkManagerSettings)
