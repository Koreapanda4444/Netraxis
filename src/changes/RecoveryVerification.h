#pragma once
#include "RecoveryExecutor.h"
#include "ChangeVerification.h"
namespace netraxis {
struct RecoveryVerification {
    bool complete = false;
    ChangeExecution original;
    QMap<QUuid, ChangeVerification> restoration;
    QStringList failures;
};
RecoveryVerification verifyRecovery(const RecoveryPreparation &, IChangeExecutionBackend &, IChangeJournal &,
                                    const TaskContext &);
} // namespace netraxis
