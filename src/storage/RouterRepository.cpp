#include "CoreRepository.h"
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
namespace {
QString key(const QUuid &id) { return id.toString(QUuid::WithoutBraces); }
} // namespace
Result<RouterPreferences> CoreRepository::routerPreferences(const QUuid &router) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<RouterPreferences>::failure(ready.error());
    QSqlQuery query(store_.database());
    query.prepare(
        "SELECT p.payload FROM routers r LEFT JOIN router_preferences p ON p.router_id=r.id WHERE r.id=?");
    query.addBindValue(key(router));
    if (!query.exec())
        return Result<RouterPreferences>::failure(storageError("Read router preferences"));
    if (!query.next())
        return Result<RouterPreferences>::failure(
            {ErrorCode::Conflict, "The router profile no longer exists.", false, "router_repository"});
    if (query.value(0).isNull()) {
        RouterPreferences defaults;
        defaults.routerId = router;
        return Result<RouterPreferences>::success(defaults);
    }
    const auto document = QJsonDocument::fromJson(query.value(0).toByteArray());
    auto value = RouterPreferences::fromJson(document.object());
    if (!document.isObject() || !value || value.value().routerId != router)
        return Result<RouterPreferences>::failure({ErrorCode::CorruptData,
                                                   "Stored router preferences are inconsistent.", false,
                                                   "router_repository"});
    return value;
}
Status CoreRepository::saveRouterPreferences(const RouterPreferences &preferences) {
    auto valid = preferences.validate();
    if (!valid)
        return valid;
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    QSqlQuery query(store_.database());
    query.prepare("INSERT INTO router_preferences(router_id,payload) VALUES(?,?) ON CONFLICT(router_id) DO "
                  "UPDATE SET payload=excluded.payload");
    query.addBindValue(key(preferences.routerId));
    query.addBindValue(QString::fromUtf8(QJsonDocument(preferences.toJson()).toJson(QJsonDocument::Compact)));
    return query.exec() ? success() : Status::failure(storageError("Save router preferences"));
}
} // namespace netraxis
namespace netraxis {
Result<std::optional<RouterIdentityBinding>> CoreRepository::routerBinding(const QUuid &router) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<std::optional<RouterIdentityBinding>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT b.payload FROM routers r LEFT JOIN router_identity_bindings b ON b.router_id=r.id "
              "WHERE r.id=?");
    q.addBindValue(key(router));
    if (!q.exec())
        return Result<std::optional<RouterIdentityBinding>>::failure(
            storageError("Read router identity binding"));
    if (!q.next())
        return Result<std::optional<RouterIdentityBinding>>::failure(
            {ErrorCode::Conflict, "The router profile no longer exists.", false, "router_repository"});
    if (q.value(0).isNull())
        return Result<std::optional<RouterIdentityBinding>>::success({});
    auto doc = QJsonDocument::fromJson(q.value(0).toByteArray());
    auto binding = RouterIdentityBinding::fromJson(doc.object());
    if (!binding || binding.value().routerId != router)
        return Result<std::optional<RouterIdentityBinding>>::failure(
            {ErrorCode::CorruptData, "Stored router identity is inconsistent.", false, "router_repository"});
    return Result<std::optional<RouterIdentityBinding>>::success(binding.value());
}
Status CoreRepository::saveRouterBinding(const RouterIdentityBinding &binding) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    auto valid = binding.validate();
    if (!valid)
        return valid;
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO router_identity_bindings(router_id,payload) VALUES(?,?) ON CONFLICT(router_id) DO "
              "UPDATE SET payload=excluded.payload");
    q.addBindValue(key(binding.routerId));
    q.addBindValue(QString::fromUtf8(QJsonDocument(binding.toJson()).toJson(QJsonDocument::Compact)));
    return q.exec() ? success() : Status::failure(storageError("Save approved router identity"));
}
} // namespace netraxis
namespace netraxis {
Result<RouterOperationRecord> CoreRepository::prepareRouterOperation(const RouterOperationRecord &record) {
    auto valid = record.validate();
    if (!valid)
        return Result<RouterOperationRecord>::failure(valid.error());
    auto ready = store_.checkThread();
    if (!ready)
        return Result<RouterOperationRecord>::failure(ready.error());
    if (record.state != RouterOperationState::Planned)
        return Result<RouterOperationRecord>::failure(
            {ErrorCode::InvalidInput, "A new operation must begin as a plan.", false, "router_operation"});
    QSqlQuery linked(store_.database());
    linked.prepare("SELECT 1 FROM workspace_router_links WHERE workspace_id=? AND router_id=?");
    linked.addBindValue(key(record.workspaceId));
    linked.addBindValue(key(record.routerId));
    if (!linked.exec() || !linked.next())
        return Result<RouterOperationRecord>::failure(
            {ErrorCode::Conflict, "The operation's router is not linked to this workspace.", false,
             "router_operation"});
    auto previous = routerOperation(record.id);
    if (!previous)
        return Result<RouterOperationRecord>::failure(previous.error());
    if (previous.value()) {
        const auto &old = *previous.value();
        if (old.routerId != record.routerId || old.workspaceId != record.workspaceId ||
            old.resource != record.resource || old.targetDigest != record.targetDigest ||
            old.desiredDigest != record.desiredDigest)
            return Result<RouterOperationRecord>::failure(
                {ErrorCode::Conflict, "An operation ID cannot be reused with another target or payload.",
                 false, "router_operation"});
        return Result<RouterOperationRecord>::success(old);
    }
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO router_operations VALUES(?,?,?,?,?,?,?,?,?)");
    q.addBindValue(key(record.id));
    q.addBindValue(key(record.routerId));
    q.addBindValue(key(record.workspaceId));
    q.addBindValue(record.resource);
    q.addBindValue(record.targetDigest);
    q.addBindValue(record.desiredDigest);
    q.addBindValue(int(record.state));
    q.addBindValue(record.createdAt.toMSecsSinceEpoch());
    q.addBindValue(record.updatedAt.toMSecsSinceEpoch());
    return q.exec() ? Result<RouterOperationRecord>::success(record)
                    : Result<RouterOperationRecord>::failure(storageError("Prepare router operation"));
}
Result<std::optional<RouterOperationRecord>> CoreRepository::routerOperation(const QUuid &id) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<std::optional<RouterOperationRecord>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare(
        "SELECT router_id,workspace_id,resource,target_digest,desired_digest,state,created_at,updated_at "
        "FROM router_operations WHERE id=?");
    q.addBindValue(key(id));
    if (!q.exec())
        return Result<std::optional<RouterOperationRecord>>::failure(storageError("Read router operation"));
    if (!q.next())
        return Result<std::optional<RouterOperationRecord>>::success({});
    RouterOperationRecord record{id,
                                 QUuid(q.value(0).toString()),
                                 QUuid(q.value(1).toString()),
                                 q.value(2).toString(),
                                 q.value(3).toByteArray(),
                                 q.value(4).toByteArray(),
                                 RouterOperationState(q.value(5).toInt()),
                                 QDateTime::fromMSecsSinceEpoch(q.value(6).toLongLong(), Qt::UTC),
                                 QDateTime::fromMSecsSinceEpoch(q.value(7).toLongLong(), Qt::UTC)};
    auto valid = record.validate();
    return valid ? Result<std::optional<RouterOperationRecord>>::success(record)
                 : Result<std::optional<RouterOperationRecord>>::failure(valid.error());
}
Status CoreRepository::finishRouterOperation(const QUuid &id, RouterOperationState state) {
    auto previous = routerOperation(id);
    if (!previous)
        return Status::failure(previous.error());
    if (!previous.value() || !validRouterOperationTransition(previous.value()->state, state))
        return Status::failure({ErrorCode::Conflict,
                                "The router operation transition is invalid or already final.", false,
                                "router_operation"});
    QSqlQuery q(store_.database());
    q.prepare("UPDATE router_operations SET state=?,updated_at=? WHERE id=? AND state=?");
    q.addBindValue(int(state));
    q.addBindValue(qMax(QDateTime::currentDateTimeUtc().toMSecsSinceEpoch(),
                        previous.value()->createdAt.toMSecsSinceEpoch()));
    q.addBindValue(key(id));
    q.addBindValue(int(previous.value()->state));
    return q.exec() && q.numRowsAffected() == 1
               ? success()
               : Status::failure(storageError("Record router operation result"));
}
} // namespace netraxis
namespace netraxis {
Result<RouterAccessPolicy> CoreRepository::routerAccessPolicy(const QUuid &router) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<RouterAccessPolicy>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT t.payload FROM routers r LEFT JOIN router_trust t ON t.router_id=r.id WHERE r.id=?");
    q.addBindValue(key(router));
    if (!q.exec())
        return Result<RouterAccessPolicy>::failure(storageError("Read router trust policy"));
    if (!q.next())
        return Result<RouterAccessPolicy>::failure(
            {ErrorCode::Conflict, "The router profile no longer exists.", false, "router_repository"});
    if (q.value(0).isNull())
        return Result<RouterAccessPolicy>::success({});
    return RouterAccessPolicy::fromJson(QJsonDocument::fromJson(q.value(0).toByteArray()).object());
}
Status CoreRepository::saveRouterAccessPolicy(const QUuid &router, const RouterAccessPolicy &policy) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    auto valid = policy.validate();
    if (!valid)
        return valid;
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO router_trust(router_id,payload) VALUES(?,?) ON CONFLICT(router_id) DO UPDATE SET "
              "payload=excluded.payload");
    q.addBindValue(key(router));
    q.addBindValue(QString::fromUtf8(QJsonDocument(policy.toJson()).toJson(QJsonDocument::Compact)));
    return q.exec() ? success() : Status::failure(storageError("Save router trust policy"));
}
} // namespace netraxis

namespace netraxis {
Status CoreRepository::forgetRouterBinding(const QUuid &router) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    QSqlQuery q(store_.database());
    q.prepare("DELETE FROM router_identity_bindings WHERE router_id=?");
    q.addBindValue(key(router));
    return q.exec() ? success() : Status::failure(storageError("Forget router identity"));
}
} // namespace netraxis

namespace netraxis {
Result<QVector<RouterOperationRecord>> CoreRepository::unresolvedRouterOperations(const QUuid &router) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<RouterOperationRecord>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT id FROM router_operations WHERE router_id=? AND state IN (?,?) ORDER BY created_at "
              "DESC LIMIT 256");
    q.addBindValue(key(router));
    q.addBindValue(int(RouterOperationState::InFlight));
    q.addBindValue(int(RouterOperationState::Uncertain));
    if (!q.exec())
        return Result<QVector<RouterOperationRecord>>::failure(
            storageError("Read unresolved router operations"));
    QVector<RouterOperationRecord> records;
    while (q.next()) {
        auto record = routerOperation(QUuid(q.value(0).toString()));
        if (!record)
            return Result<QVector<RouterOperationRecord>>::failure(record.error());
        if (record.value())
            records << *record.value();
    }
    return Result<QVector<RouterOperationRecord>>::success(records);
}
} // namespace netraxis
