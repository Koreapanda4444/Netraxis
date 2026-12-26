#include "RecoveryVerification.h"
namespace netraxis {
RecoveryVerification verifyRecovery(const RecoveryPreparation &prepared, IChangeExecutionBackend &backend,
                                    IChangeJournal &journal, const TaskContext &task) {
    RecoveryVerification result;
    result.original = prepared.original.execution;
    result.failures = prepared.blockers;
    auto originalSteps = prepared.original.plan.steps();
    auto context = backend.currentContext();
    if (!context || !sameChangeContext(context.value(), prepared.context)) {
        result.failures << "Recovery network context is no longer current.";
        return result;
    }
    QSet<QUuid> covered;
    for (const auto &action : prepared.actions) {
        qsizetype index = -1;
        for (qsizetype n = 0; n < originalSteps.size(); ++n)
            if (originalSteps[n].setting.id == action.originalStepId)
                index = n;
        if (index < 0 || index >= result.original.steps.size()) {
            result.failures << "Original recovery step is missing.";
            continue;
        }
        covered << action.originalStepId;
        auto expected = originalSteps[index];
        expected.target = action.currentTarget;
        auto verification = verifyChangeState(expected, prepared.context, backend, task, true);
        result.restoration.insert(action.originalStepId, verification);
        auto state = result.original.steps[index];
        state.state = ChangeStepState::Compensating;
        auto checkpoint = journal.record(prepared.original.plan.id(), state);
        if (!checkpoint) {
            result.failures << checkpoint.error().message;
            continue;
        }
        state.completedAt = QDateTime::currentDateTimeUtc();
        state.evidence = verification.evidence;
        if (verification.matched) {
            state.state = ChangeStepState::Compensated;
            state.error.reset();
        } else {
            state.state = ChangeStepState::CompensationFailed;
            state.error = verification.error.value_or(Error{ErrorCode::Conflict,
                                                            "Original state could not be verified.", false,
                                                            "recovery_verification"});
            result.failures << state.error->message;
        }
        checkpoint = journal.record(prepared.original.plan.id(), state);
        if (!checkpoint)
            result.failures << checkpoint.error().message;
        result.original.steps[index] = state;
    }
    for (const auto &s : result.original.steps)
        if ((s.state == ChangeStepState::Applied || s.state == ChangeStepState::Verified ||
             s.state == ChangeStepState::Uncertain || s.state == ChangeStepState::Compensating ||
             s.state == ChangeStepState::CompensationFailed) &&
            !covered.contains(s.stepId))
            result.failures << "An unresolved mutation has no verified recovery observation.";
    result.complete = result.failures.isEmpty();
    result.original.state = result.complete ? ChangeRunState::Recovered : ChangeRunState::RecoveryFailed;
    result.original.completedAt = QDateTime::currentDateTimeUtc();
    if (result.complete)
        result.original.error.reset();
    else
        result.original.error =
            Error{ErrorCode::Conflict, result.failures.join('\n').left(4096), false, "recovery_verification"};
    auto final = journal.finish(result.original);
    if (!final) {
        result.complete = false;
        result.failures << final.error().message;
        result.original.state = ChangeRunState::Uncertain;
        result.original.error = final.error();
    }
    return result;
}
} // namespace netraxis
