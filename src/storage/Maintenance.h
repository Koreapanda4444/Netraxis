#pragma once
#include "SqliteStore.h"
#include "core/TaskManager.h"
namespace netraxis {
class Maintenance final {
  public:
    static Status clean(SqliteStore &store, int retentionDays, qint64 budgetBytes,
                        const TaskContext &context);
    static Status clear(SqliteStore &store, const TaskContext &context);
};
} // namespace netraxis
