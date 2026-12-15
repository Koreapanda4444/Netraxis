#include "SqliteStore.h"
#include "core/Paths.h"
#include <QFile>
#include <QFileInfo>
#include <QSqlQuery>
#include <QUuid>
namespace netraxis {
Error storageError(const QString &operation) {
    return {ErrorCode::Storage, operation + " failed. The stored data was not changed successfully.", true,
            "storage"};
}
SqliteStore::~SqliteStore() { close(); }
Result<QString> SqliteStore::defaultPath() {
    auto dir = dataDirectory();
    return dir ? Result<QString>::success(dir.value() + "/netraxis.sqlite")
               : Result<QString>::failure(dir.error());
}
Status SqliteStore::open(const QString &path) {
    if (database_.isValid() || path.isEmpty() || QFileInfo(path).isSymLink())
        return Status::failure(storageError("Open database"));
    QFile guard(path);
    if (!guard.open(QIODevice::ReadWrite) ||
        !guard.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
        return Status::failure(storageError("Protect database"));
    guard.close();
    name_ = QUuid::createUuid().toString();
    path_ = path;
    owner_ = QThread::currentThread();
    database_ = QSqlDatabase::addDatabase("QSQLITE", name_);
    database_.setDatabaseName(path);
    database_.setConnectOptions("QSQLITE_BUSY_TIMEOUT=5000");
    if (!database_.open()) {
        close();
        return Status::failure(storageError("Open SQLite"));
    }
    for (const auto &sql : {"PRAGMA foreign_keys=ON", "PRAGMA journal_mode=WAL", "PRAGMA synchronous=NORMAL",
                            "PRAGMA secure_delete=ON"}) {
        auto r = exec(sql);
        if (!r) {
            close();
            return r;
        }
    }
    QSqlQuery q(database_);
    if (!q.exec("PRAGMA journal_mode") || !q.next() || q.value(0).toString().toLower() != "wal") {
        close();
        return Status::failure(storageError("Enable WAL"));
    }
    return success();
}
void SqliteStore::close() {
    if (database_.isValid()) {
        database_.close();
        database_ = QSqlDatabase();
        QSqlDatabase::removeDatabase(name_);
    }
    name_.clear();
    path_.clear();
    owner_ = nullptr;
}
Status SqliteStore::checkThread() const {
    return database_.isOpen() && owner_ == QThread::currentThread()
               ? success()
               : Status::failure(storageError("Database thread ownership"));
}
Status SqliteStore::exec(const QString &sql) {
    auto valid = checkThread();
    if (!valid)
        return valid;
    QSqlQuery query(database_);
    return query.exec(sql) ? success() : Status::failure(storageError("Database statement"));
}
Status SqliteStore::transaction(const std::function<Status()> &work) {
    auto ready = checkThread();
    if (!ready)
        return ready;
    if (!database_.transaction())
        return Status::failure(storageError("Begin transaction"));
    try {
        auto result = work();
        if (!result) {
            database_.rollback();
            return result;
        }
        if (database_.commit())
            return success();
    } catch (...) {
        database_.rollback();
        return Status::failure(storageError("Transaction"));
    }
    database_.rollback();
    return Status::failure(storageError("Commit transaction"));
}
Status SqliteStore::savepoint(const std::function<Status()> &work) {
    auto ready = checkThread();
    if (!ready)
        return ready;
    auto key = "operation_" + QUuid::createUuid().toString(QUuid::Id128);
    ready = exec("SAVEPOINT " + key);
    if (!ready)
        return ready;
    try {
        auto result = work();
        if (result) {
            auto committed = exec("RELEASE SAVEPOINT " + key);
            if (committed)
                return committed;
            result = committed;
        }
        exec("ROLLBACK TO SAVEPOINT " + key);
        exec("RELEASE SAVEPOINT " + key);
        return result;
    } catch (...) {
        exec("ROLLBACK TO SAVEPOINT " + key);
        exec("RELEASE SAVEPOINT " + key);
        return Status::failure(storageError("Savepoint"));
    }
}
} // namespace netraxis
