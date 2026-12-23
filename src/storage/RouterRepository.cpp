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
