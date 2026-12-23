#include "LinuxSecretService.h"
#include "platform/base/CredentialStore.h"
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusVariant>
#include <QEventLoop>
#include <QTimer>
namespace netraxis {
namespace {
using secretservice::Attributes;
using secretservice::Secret;
const QString service = "org.freedesktop.secrets", root = "/org/freedesktop/secrets";
Error unavailable() {
    return {ErrorCode::PermissionDenied,
            "The desktop Secret Service is unavailable, locked or requires user interaction. No plaintext "
            "fallback is used.",
            false, "credential_store"};
}
Result<QDBusMessage> invoke(const QDBusConnection &bus, const QString &path, const QString &interface,
                            const QString &method, const QVariantList &arguments, const TaskContext &task) {
    auto ready = task.check();
    if (!ready)
        return Result<QDBusMessage>::failure(ready.error());
    if (!bus.isConnected())
        return Result<QDBusMessage>::failure(unavailable());
    auto message = QDBusMessage::createMethodCall(service, path, interface, method);
    message.setArguments(arguments);
    auto bounded = task.bounded(2000);
    QDBusPendingCallWatcher watcher(bus.asyncCall(message, int(qMax<qint64>(1, bounded.remainingTimeMs()))));
    QEventLoop loop;
    QTimer timer;
    timer.setInterval(25);
    std::optional<Error> failure;
    QObject::connect(&watcher, &QDBusPendingCallWatcher::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        auto state = bounded.check();
        if (!state) {
            failure = state.error();
            loop.quit();
        }
    });
    timer.start();
    if (!watcher.isFinished())
        loop.exec();
    timer.stop();
    if (failure)
        return Result<QDBusMessage>::failure(*failure);
    ready = task.check();
    if (!ready)
        return Result<QDBusMessage>::failure(ready.error());
    auto reply = watcher.reply();
    if (reply.type() == QDBusMessage::ErrorMessage)
        return Result<QDBusMessage>::failure(unavailable());
    return Result<QDBusMessage>::success(reply);
}
class Session final {
    SecretServiceCall call_;

  public:
    explicit Session(SecretServiceCall call) : call_(std::move(call)) {}
    QDBusObjectPath path{QString("/")};
    ~Session() {
        if (path.path() != "/") {
            TaskContext cleanup(std::make_shared<std::atomic_bool>(false), QDeadlineTimer(250));
            call_(path.path(), "org.freedesktop.Secret.Session", "Close", {}, cleanup);
        }
    }
    Result<QVariantList> request(const QString &path, const QString &interface, const QString &method,
                                 const QVariantList &arguments, const TaskContext &task) {
        auto ready = task.check();
        if (!ready)
            return Result<QVariantList>::failure(ready.error());
        return call_(path, interface, method, arguments, task);
    }
    Status open(const TaskContext &task) {
        auto reply = request(root, "org.freedesktop.Secret.Service", "OpenSession",
                             {QString("plain"), QVariant::fromValue(QDBusVariant(QString()))}, task);
        if (!reply)
            return Status::failure(reply.error());
        const auto args = reply.value();
        if (args.size() != 2 || !args[1].canConvert<QDBusObjectPath>())
            return Status::failure(unavailable());
        path = qvariant_cast<QDBusObjectPath>(args[1]);
        return path.path() == "/" ? Status::failure(unavailable()) : success();
    }
    Result<std::optional<QDBusObjectPath>> find(const QUuid &id, const TaskContext &task) {
        if (id.isNull())
            return Result<std::optional<QDBusObjectPath>>::failure(
                {ErrorCode::InvalidInput, "A credential reference is required.", false, "credential_store"});
        Attributes attributes{{"application", "io.netraxis"},
                              {"reference", id.toString(QUuid::WithoutBraces)}};
        auto reply = request(root, "org.freedesktop.Secret.Service", "SearchItems",
                             {QVariant::fromValue(attributes)}, task);
        if (!reply)
            return Result<std::optional<QDBusObjectPath>>::failure(reply.error());
        const auto args = reply.value();
        if (args.size() != 2)
            return Result<std::optional<QDBusObjectPath>>::failure(unavailable());
        auto unlocked = qdbus_cast<QList<QDBusObjectPath>>(args[0]);
        auto locked = qdbus_cast<QList<QDBusObjectPath>>(args[1]);
        if (!locked.isEmpty() || unlocked.size() > 1)
            return Result<std::optional<QDBusObjectPath>>::failure(unavailable());
        return Result<std::optional<QDBusObjectPath>>::success(
            unlocked.isEmpty() ? std::optional<QDBusObjectPath>{} : std::optional(unlocked.first()));
    }
};
class LinuxCredentialStore final : public ICredentialStore {
    SecretServiceCall call_;
    Status size(const SecretValue &secret) const {
        return secret.bytes().empty() || secret.bytes().size() > 65536
                   ? Status::failure({ErrorCode::InvalidInput,
                                      "Credential size is outside the supported range.", false,
                                      "credential_store"})
                   : success();
    }
    Secret transfer(const Session &session, const SecretValue &value) const {
        return {
            session.path,
            {},
            QByteArray(reinterpret_cast<const char *>(value.bytes().data()), qsizetype(value.bytes().size())),
            "application/octet-stream"};
    }

  public:
    explicit LinuxCredentialStore(SecretServiceCall call) : call_(std::move(call)) {
        qDBusRegisterMetaType<Secret>();
        qDBusRegisterMetaType<Attributes>();
        qDBusRegisterMetaType<QList<QDBusObjectPath>>();
    }
    Result<QUuid> create(const SecretValue &value, const TaskContext &task) override {
        auto valid = size(value);
        if (!valid)
            return Result<QUuid>::failure(valid.error());
        Session session(call_);
        valid = session.open(task);
        if (!valid)
            return Result<QUuid>::failure(valid.error());
        auto alias =
            session.request(root, "org.freedesktop.Secret.Service", "ReadAlias", {QString("default")}, task);
        if (!alias)
            return Result<QUuid>::failure(alias.error());
        const auto args = alias.value();
        if (args.size() != 1)
            return Result<QUuid>::failure(unavailable());
        auto collection = qvariant_cast<QDBusObjectPath>(args[0]);
        if (collection.path() == "/")
            return Result<QUuid>::failure(unavailable());
        auto locked =
            session.request(collection.path(), "org.freedesktop.DBus.Properties", "Get",
                            {QString("org.freedesktop.Secret.Collection"), QString("Locked")}, task);
        if (!locked || locked.value().size() != 1 ||
            qvariant_cast<QDBusVariant>(locked.value()[0]).variant().toBool())
            return Result<QUuid>::failure(unavailable());
        const auto id = QUuid::createUuid();
        Attributes attributes{{"application", "io.netraxis"},
                              {"reference", id.toString(QUuid::WithoutBraces)}};
        QVariantMap properties{{"org.freedesktop.Secret.Item.Label", QString("Netraxis credential")},
                               {"org.freedesktop.Secret.Item.Attributes", QVariant::fromValue(attributes)}};
        auto secret = transfer(session, value);
        auto created = session.request(collection.path(), "org.freedesktop.Secret.Collection", "CreateItem",
                                       {properties, QVariant::fromValue(secret), false}, task);
        secret.value.fill('\0');
        if (!created)
            return Result<QUuid>::failure(created.error());
        const auto out = created.value();
        if (out.size() != 2 || qvariant_cast<QDBusObjectPath>(out[0]).path() == "/" ||
            qvariant_cast<QDBusObjectPath>(out[1]).path() != "/")
            return Result<QUuid>::failure(unavailable());
        return Result<QUuid>::success(id);
    }
    Result<SecretValue> read(const QUuid &id, const TaskContext &task) override {
        Session session(call_);
        auto valid = session.open(task);
        if (!valid)
            return Result<SecretValue>::failure(valid.error());
        auto item = session.find(id, task);
        if (!item)
            return Result<SecretValue>::failure(item.error());
        if (!item.value())
            return Result<SecretValue>::failure({ErrorCode::Conflict,
                                                 "The saved credential is no longer available.", false,
                                                 "credential_store"});
        auto reply = session.request(item.value()->path(), "org.freedesktop.Secret.Item", "GetSecret",
                                     {QVariant::fromValue(session.path)}, task);
        if (!reply)
            return Result<SecretValue>::failure(reply.error());
        if (reply.value().size() != 1)
            return Result<SecretValue>::failure(unavailable());
        auto secret = qdbus_cast<Secret>(reply.value()[0]);
        if (secret.session != session.path || !secret.parameters.isEmpty() || secret.value.isEmpty() ||
            secret.value.size() > 65536)
            return Result<SecretValue>::failure(unavailable());
        SecretValue result(std::span<const unsigned char>(
            reinterpret_cast<const unsigned char *>(secret.value.constData()), size_t(secret.value.size())));
        secret.value.fill('\0');
        return Result<SecretValue>::success(std::move(result));
    }
    Status update(const QUuid &id, const SecretValue &value, const TaskContext &task) override {
        auto valid = size(value);
        if (!valid)
            return valid;
        Session session(call_);
        valid = session.open(task);
        if (!valid)
            return valid;
        auto item = session.find(id, task);
        if (!item)
            return Status::failure(item.error());
        if (!item.value())
            return Status::failure({ErrorCode::Conflict, "The saved credential is no longer available.",
                                    false, "credential_store"});
        auto secret = transfer(session, value);
        auto reply = session.request(item.value()->path(), "org.freedesktop.Secret.Item", "SetSecret",
                                     {QVariant::fromValue(secret)}, task);
        secret.value.fill('\0');
        return reply ? success() : Status::failure(reply.error());
    }
    Status remove(const QUuid &id, const TaskContext &task) override {
        Session session(call_);
        auto valid = session.open(task);
        if (!valid)
            return valid;
        auto item = session.find(id, task);
        if (!item)
            return Status::failure(item.error());
        if (!item.value())
            return success();
        auto reply = session.request(item.value()->path(), "org.freedesktop.Secret.Item", "Delete", {}, task);
        if (!reply)
            return Status::failure(reply.error());
        return reply.value().size() == 1 && qvariant_cast<QDBusObjectPath>(reply.value()[0]).path() == "/"
                   ? success()
                   : Status::failure(unavailable());
    }
};
} // namespace
std::unique_ptr<ICredentialStore> createLinuxCredentialStore(SecretServiceCall call) {
    return std::make_unique<LinuxCredentialStore>(std::move(call));
}
std::unique_ptr<ICredentialStore> createLinuxCredentialStore() {
    return createLinuxCredentialStore([](const QString &path, const QString &interface, const QString &method,
                                         const QVariantList &arguments,
                                         const TaskContext &task) -> Result<QVariantList> {
        auto reply = invoke(QDBusConnection::sessionBus(), path, interface, method, arguments, task);
        return reply ? Result<QVariantList>::success(reply.value().arguments())
                     : Result<QVariantList>::failure(reply.error());
    });
}
} // namespace netraxis
