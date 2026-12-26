#pragma once
#include "ChangeExecutor.h"
namespace netraxis {
struct ChangeJournalEntry {
    NetworkChangePlan plan;
    ChangeExecution execution;
};
class SqliteChangeJournal final : public IChangeJournal {
  public:
    explicit SqliteChangeJournal(SqliteStore &, const QUuid &session = QUuid::createUuid());
    Status start(const NetworkChangePlan &) override;
    Status record(const QUuid &, const ChangeStepExecution &) override;
    Status finish(const ChangeExecution &) override;
    Result<ChangeJournalEntry> get(const QUuid &);
    Result<QVector<ChangeJournalEntry>> history(const QUuid &workspace, int limit = 50,
                                                bool unresolvedOnly = false);
    Status recoverInterrupted(const QUuid &workspace, bool includeCurrent = false);

  private:
    Status durable();
    SqliteStore &store_;
    QUuid session_;
};
} // namespace netraxis
