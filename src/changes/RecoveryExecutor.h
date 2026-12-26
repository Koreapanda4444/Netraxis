#pragma once
#include "ChangeCompensation.h"
namespace netraxis {
struct RecoveryPreparation {
    ChangeJournalEntry original;
    WorkspaceContext context;
    QVector<CompensationAction> actions;
    std::optional<NetworkChangePlan> plan;
    QStringList blockers;
};
Result<RecoveryPreparation> prepareRecovery(const ChangeJournalEntry &, const PublishedService &,
                                            IChangeExecutionBackend &, const TaskContext &);
ChangeExecution executeRecovery(const RecoveryPreparation &, const ChangeApproval &,
                                IChangeExecutionBackend &, IChangeJournal &, const TaskContext &);
} // namespace netraxis
