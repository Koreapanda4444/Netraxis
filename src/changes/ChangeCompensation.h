#pragma once
#include "ChangeJournal.h"
namespace netraxis {
struct CompensationAction {
    QUuid originalStepId;
    ChangeTarget currentTarget;
    std::optional<PreparedChangeStep> reverse;
    bool alreadyRestored = false;
    QStringList limitations;
};
Result<CompensationAction> proposeCompensation(const PreparedChangeStep &, const ChangeStepExecution &,
                                               const StepInspection &);
} // namespace netraxis
