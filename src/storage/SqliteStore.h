#pragma once
#include "core/Result.h"
#include <QSqlDatabase>
#include <QThread>
#include <functional>
namespace netraxis {
class SqliteStore final {
  public:
    SqliteStore() = default;
    ~SqliteStore();
    SqliteStore(const SqliteStore &) = delete;
    SqliteStore &operator=(const SqliteStore &) = delete;
    static Result<QString> defaultPath();
    Status open(const QString &path);
    void close();
    Status checkThread() const;
    Status exec(const QString &sql);
    Status transaction(const std::function<Status()> &work);
    Status savepoint(const std::function<Status()> &work);
    QSqlDatabase &database() { return database_; }
    QString path() const { return path_; }

  private:
    QSqlDatabase database_;
    QString name_, path_;
    QThread *owner_ = nullptr;
};
Error storageError(const QString &operation);
} // namespace netraxis
