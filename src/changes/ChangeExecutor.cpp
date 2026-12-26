#include "ChangeExecutor.h"
#include "ChangeVerification.h"
namespace netraxis {
namespace {
Error blocked(const QString &s) { return {ErrorCode::Conflict, s, false, "change_executor"}; }
} // namespace
ChangeExecution executeChangePlan(const NetworkChangePlan &p, const ChangeApproval &approval,
                                  IChangeExecutionBackend &backend, IChangeJournal &journal,
                                  const TaskContext &task) {
    ChangeExecution run;
    run.planId = p.id();
    run.publicationId = p.publicationId();
    run.startedAt = QDateTime::currentDateTimeUtc();
    auto steps = p.steps();
    for (qsizetype n = 0; n < steps.size(); ++n)
        run.steps << ChangeStepExecution{
            steps[n].setting.id, int(n), ChangeStepState::Planned, {}, {}, {}, {}};
    auto preflight = runChangePreflight(p, backend, task);
    if (!preflight.ready()) {
        run.error = blocked("Preflight blocked execution; no mutation was submitted.");
        run.completedAt = QDateTime::currentDateTimeUtc();
        return run;
    }
    auto approved = approval.check(p);
    if (!approved) {
        run.error = approved.error();
        run.completedAt = QDateTime::currentDateTimeUtc();
        return run;
    }
    auto started = journal.start(p);
    if (!started) {
        run.error = started.error();
        run.completedAt = QDateTime::currentDateTimeUtc();
        return run;
    }
    approved = approval.consume(p);
    if (!approved) {
        run.error = approved.error();
        run.completedAt = QDateTime::currentDateTimeUtc();
        journal.finish(run);
        return run;
    }
    run.state = ChangeRunState::Running;
    int applied = 0;
    for (qsizetype n = 0; n < steps.size(); ++n) {
        auto &result = run.steps[n];
        const auto &step = steps[n];
        auto current = backend.currentContext();
        auto ready = task.check();
        if (!ready || !current || !sameChangeContext(current.value(), p.context())) {
            run.error = !ready ? ready.error()
                               : blocked("Workspace or network changed; remaining mutations were stopped.");
            run.state = applied ? ChangeRunState::Partial : ChangeRunState::Blocked;
            break;
        }
        auto fresh = inspectChangeStep(step, backend, task);
        if (!fresh.ready) {
            result.state = ChangeStepState::Failed;
            result.error = blocked(fresh.failures.join('\n'));
            result.completedAt = QDateTime::currentDateTimeUtc();
            run.error = result.error;
            run.state = applied ? ChangeRunState::Partial : ChangeRunState::Blocked;
            journal.record(p.id(), result);
            break;
        }
        result.state = ChangeStepState::InFlight;
        result.startedAt = QDateTime::currentDateTimeUtc();
        auto recorded = journal.record(p.id(), result);
        if (!recorded) {
            run.error = recorded.error();
            run.state = ChangeRunState::Uncertain;
            break;
        }
        auto mutation = backend.apply(step, task);
        result.completedAt = QDateTime::currentDateTimeUtc();
        if (!mutation) {
            result.state = ChangeStepState::Uncertain;
            result.error = mutation.error();
            run.error = mutation.error();
            run.state = ChangeRunState::Uncertain;
            journal.record(p.id(), result);
            break;
        }
        result.state = ChangeStepState::Applied;
        ++applied;
        recorded = journal.record(p.id(), result);
        if (!recorded) {
            run.error = recorded.error();
            run.state = ChangeRunState::Uncertain;
            break;
        }
        auto verification = verifyChangeState(step, p.context(), backend, task);
        if (!verification.matched) {
            result.state = ChangeStepState::Uncertain;
            result.error = verification.error.value_or(blocked("Readback was inconclusive."));
            result.evidence = verification.evidence;
            run.error = result.error;
            run.state = ChangeRunState::Uncertain;
            journal.record(p.id(), result);
            break;
        }
        result.state = ChangeStepState::Verified;
        result.evidence = verification.evidence;
        result.completedAt = QDateTime::currentDateTimeUtc();
        recorded = journal.record(p.id(), result);
        if (!recorded) {
            run.error = recorded.error();
            run.state = ChangeRunState::Uncertain;
            break;
        }
    }
    if (applied == steps.size() && run.state == ChangeRunState::Running)
        run.state = ChangeRunState::Completed;
    for (auto &step : run.steps)
        if (step.state == ChangeStepState::Planned) {
            step.state = ChangeStepState::Skipped;
            step.completedAt = QDateTime::currentDateTimeUtc();
            journal.record(p.id(), step);
        }
    run.completedAt = QDateTime::currentDateTimeUtc();
    auto final = journal.finish(run);
    if (!final) {
        run.state = ChangeRunState::Uncertain;
        run.error = final.error();
    }
    return run;
}
} // namespace netraxis
