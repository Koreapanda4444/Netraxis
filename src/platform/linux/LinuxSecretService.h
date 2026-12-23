#pragma once
#include <QDBusArgument>
#include <QDBusObjectPath>
#include <QMap>
#include "platform/base/CredentialStore.h"
#include <functional>
namespace netraxis::secretservice {
using Attributes = QMap<QString, QString>;
struct Secret {
    QDBusObjectPath session;
    QByteArray parameters, value;
    QString contentType;
};
inline QDBusArgument &operator<<(QDBusArgument &arg, const Secret &value) {
    arg.beginStructure();
    arg << value.session << value.parameters << value.value << value.contentType;
    arg.endStructure();
    return arg;
}
inline const QDBusArgument &operator>>(const QDBusArgument &arg, Secret &value) {
    arg.beginStructure();
    arg >> value.session >> value.parameters >> value.value >> value.contentType;
    arg.endStructure();
    return arg;
}
} // namespace netraxis::secretservice
Q_DECLARE_METATYPE(netraxis::secretservice::Secret)

namespace netraxis {
using SecretServiceCall = std::function<Result<QVariantList>(
    const QString &, const QString &, const QString &, const QVariantList &, const TaskContext &)>;
std::unique_ptr<ICredentialStore> createLinuxCredentialStore(SecretServiceCall call);
} // namespace netraxis
