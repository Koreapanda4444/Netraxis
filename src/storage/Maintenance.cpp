#include "Maintenance.h"
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QSqlQuery>
namespace netraxis {
namespace {
Status compact(SqliteStore &store) {
    {
        QSqlQuery query(store.database());
        if (!query.exec("PRAGMA wal_checkpoint(TRUNCATE)") || !query.next() || query.value(0).toInt() != 0)
            return Status::failure(storageError("Truncate observation journal"));
    }
    return store.exec("VACUUM");
}
Status removeBackups(SqliteStore &store) {
    const QFileInfo database(store.path());
    QDir directory(database.absolutePath());
    for (const auto &name :
         directory.entryList({database.fileName() + ".migration-*"}, QDir::Files | QDir::NoDotAndDotDot)) {
        if (!directory.remove(name))
            return Status::failure(storageError("Delete migration backup"));
    }
    return success();
}
} // namespace
Status Maintenance::clean(SqliteStore &store, int days, qint64 budget, const TaskContext &context) {
    if (days < 1 || days > 3650 || budget < 1024)
        return Status::failure(
            {ErrorCode::InvalidInput, "Invalid observation retention policy.", false, "maintenance"});
    auto result = store.transaction([&]() -> Status {
        auto ready = context.check();
        if (!ready)
            return ready;
        {
            QSqlQuery query(store.database());
            query.prepare("DELETE FROM observations WHERE observed_at<?");
            query.addBindValue(QDateTime::currentDateTimeUtc().addDays(-days).toMSecsSinceEpoch());
            if (!query.exec())
                return Status::failure(storageError("Expire observations"));
            query.prepare("DELETE FROM router_operations WHERE updated_at<? AND state IN(0,2,3,5)");
            query.addBindValue(QDateTime::currentDateTimeUtc().addDays(-days).toMSecsSinceEpoch());
            if (!query.exec())
                return Status::failure(storageError("Expire router operation history"));
            query.prepare("DELETE FROM lan_devices WHERE last_seen<?");
            query.addBindValue(QDateTime::currentDateTimeUtc().addDays(-days).toMSecsSinceEpoch());
            if (!query.exec())
                return Status::failure(storageError("Expire device observations"));
        }
        while (true) {
            ready = context.check();
            if (!ready)
                return ready;
            qint64 used = 0;
            {
                QSqlQuery query(store.database());
                if (!query.exec(
                        "SELECT COALESCE(SUM(length(CAST(payload AS BLOB))+128),0) FROM observations") ||
                    !query.next())
                    return Status::failure(storageError("Measure observations"));
                used = query.value(0).toLongLong();
            }
            if (used <= budget)
                break;
            auto removed = store.exec("DELETE FROM observations WHERE id IN (SELECT id FROM observations "
                                      "ORDER BY observed_at,id LIMIT 100)");
            if (!removed)
                return removed;
        }
        return context.check();
    });
    if (!result)
        return result;
    result = context.check();
    if (!result)
        return result;
    result = compact(store);
    return result ? removeBackups(store) : result;
}
Status Maintenance::clear(SqliteStore &store, const TaskContext &context) {
    auto result = store.transaction([&]() -> Status {
        auto ready = context.check();
        if (!ready)
            return ready;
        auto a = store.exec("DELETE FROM observations");
        return a ? store.exec("DELETE FROM workspaces") : a;
    });
    if (!result)
        return result;
    result = compact(store);
    return result ? removeBackups(store) : result;
}
} // namespace netraxis
