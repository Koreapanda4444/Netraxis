#pragma once
#include "Netlink.h"
#include <QtDBus/QDBusConnection>
#include <QtDBus/QDBusMessage>
#include <QtDBus/QDBusArgument>
#include <QtDBus/QDBusVariant>
namespace netraxis {
Result<QDBusMessage> linuxBusCall(const QString &service, const QString &path, const QString &interface,
                                  const QString &method, const QVariantList &arguments,
                                  const TaskContext &context);
Result<QVariantMap> linuxBusProperties(const QString &service, const QString &path, const QString &interface,
                                       const TaskContext &context);
bool linuxServicePresent(const QString &service);
inline QVariant unwrapBusValue(const QVariant &value) {
    return value.metaType() == QMetaType::fromType<QDBusVariant>() ? value.value<QDBusVariant>().variant()
                                                                   : value;
}
} // namespace netraxis
