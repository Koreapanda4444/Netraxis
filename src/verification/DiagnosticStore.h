#pragma once
#include "ProbeModels.h"
#include "storage/SqliteStore.h"
namespace netraxis {
class DiagnosticStore final {
  public:
    explicit DiagnosticStore(SqliteStore &s) : store_(s) {}
    Status save(const DiagnosticRun &);
    Result<QVector<DiagnosticRun>> history(const QUuid &workspace, int limit = 50);

  private:
    SqliteStore &store_;
};
} // namespace netraxis
