#include "LinuxBus.h"
#include <QtDBus/QDBusError>
#include <QElapsedTimer>
#include <QMutex>
namespace netraxis {
Result<QDBusMessage> linuxBusCall(const QString &service, const QString &path, const QString &interface,
                                  const QString &method, const QVariantList &arguments,
                                  const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QDBusMessage>::failure(ready.error());
    auto connection = QDBusConnection::systemBus();
    if (!connection.isConnected())
        return Result<QDBusMessage>::failure(
            {ErrorCode::Unsupported, "The system D-Bus is unavailable.", false, "linux_dbus"});
    auto message = QDBusMessage::createMethodCall(service, path, interface, method);
    message.setArguments(arguments);
    auto reply = connection.call(message, QDBus::Block,
                                 int(qBound<qint64>(qint64(1), context.remainingTimeMs(), qint64(5000))));
    ready = context.check();
    if (!ready)
        return Result<QDBusMessage>::failure(ready.error());
    if (reply.type() == QDBusMessage::ErrorMessage) {
        auto name = reply.errorName();
        return Result<QDBusMessage>::failure(
            {name.contains("AccessDenied") || name.contains("NotAuthorized") ||
                     name.contains("PermissionDenied")
                 ? ErrorCode::PermissionDenied
             : name.contains("ServiceUnknown") || name.contains("UnknownMethod") ||
                     name.contains("UnknownObject")
                 ? ErrorCode::Unsupported
             : name.contains("VersionIdMismatch") ? ErrorCode::Conflict
                                                  : ErrorCode::Network,
             "System network service request failed: " + name, false, "linux_dbus"});
    }
    return Result<QDBusMessage>::success(reply);
}
Result<QVariantMap> linuxBusProperties(const QString &service, const QString &path, const QString &interface,
                                       const TaskContext &context) {
    auto reply =
        linuxBusCall(service, path, "org.freedesktop.DBus.Properties", "GetAll", {interface}, context);
    if (!reply)
        return Result<QVariantMap>::failure(reply.error());
    if (reply.value().arguments().size() != 1)
        return Result<QVariantMap>::failure(linuxError(EBADMSG, "D-Bus property map"));
    return Result<QVariantMap>::success(qdbus_cast<QVariantMap>(reply.value().arguments()[0]));
}
bool linuxServicePresent(const QString &service) {
    struct Entry {
        bool present;
        qint64 at;
    };
    static QMutex mutex;
    static QElapsedTimer clock = []() {
        QElapsedTimer timer;
        timer.start();
        return timer;
    }();
    static QHash<QString, Entry> cache;
    QMutexLocker lock(&mutex);
    auto now = clock.elapsed();
    auto found = cache.constFind(service);
    if (found != cache.cend() && now - found->at < 3000)
        return found->present;
    auto message = QDBusMessage::createMethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                                  "org.freedesktop.DBus", "NameHasOwner");
    message.setArguments({service});
    auto reply = QDBusConnection::systemBus().call(message, QDBus::Block, 150);
    bool present = reply.type() != QDBusMessage::ErrorMessage && reply.arguments().size() == 1 &&
                   reply.arguments()[0].toBool();
    cache.insert(service, {present, now});
    return present;
}
} // namespace netraxis
