#include "RecoveryExecutor.h"
namespace netraxis {
namespace {
Error invalid(const QString &s) { return {ErrorCode::Conflict, s, false, "recovery_executor"}; }
class RecoveryJournal : public IChangeJournal {
  public:
    RecoveryJournal(IChangeJournal &journal, const RecoveryPreparation &prepared)
        : journal_(journal), prepared_(prepared) {
        for (const auto &s : prepared.original.execution.steps)
            original_.insert(s.stepId, s);
    }
    Status start(const NetworkChangePlan &p) override { return journal_.start(p); }
    Status record(const QUuid &id, const ChangeStepExecution &s) override {
        const CompensationAction *action = nullptr;
        for (const auto &a : prepared_.actions)
            if (a.reverse && a.reverse->setting.id == s.stepId)
                action = &a;
        if (!action)
            return Status::failure(invalid("Recovery step is not linked to its original mutation."));
        auto found = original_.find(action->originalStepId);
        if (found == original_.end())
            return Status::failure(invalid("Original step journal is missing."));
        if (s.state == ChangeStepState::InFlight) {
            auto next = found.value();
            next.state = ChangeStepState::Compensating;
            next.completedAt = {};
            auto v = journal_.record(prepared_.original.plan.id(), next);
            if (!v)
                return v;
            found.value() = next;
        }
        if (s.state == ChangeStepState::Uncertain && found->state == ChangeStepState::Compensating) {
            auto next = found.value();
            next.state = ChangeStepState::CompensationFailed;
            next.error = s.error;
            auto v = journal_.record(prepared_.original.plan.id(), next);
            if (!v)
                return v;
            found.value() = next;
        }
        return journal_.record(id, s);
    }
    Status finish(const ChangeExecution &r) override { return journal_.finish(r); }

  private:
    IChangeJournal &journal_;
    const RecoveryPreparation &prepared_;
    QMap<QUuid, ChangeStepExecution> original_;
};
} // namespace
Result<RecoveryPreparation> prepareRecovery(const ChangeJournalEntry &entry,
                                            const PublishedService &publication,
                                            IChangeExecutionBackend &backend, const TaskContext &task) {
    if (!entry.plan.validate(false) || entry.execution.planId != entry.plan.id() ||
        publication.intent.id != entry.plan.publicationId() ||
        entry.plan.purpose() != ChangePurpose::Publish || entry.execution.state == ChangeRunState::Running ||
        entry.execution.state == ChangeRunState::Blocked ||
        entry.execution.state == ChangeRunState::Completed ||
        entry.execution.state == ChangeRunState::Recovered)
        return Result<RecoveryPreparation>::failure(
            invalid("Select a stopped, partially applied publication. A service closure is continued with a "
                    "fresh Close plan."));
    auto current = backend.currentContext();
    if (!current || current.value().workspaceId != entry.plan.context().workspaceId ||
        current.value().environmentSignature != entry.plan.context().environmentSignature)
        return Result<RecoveryPreparation>::failure(
            invalid("Reconnect the original workspace and network before recovery."));
    RecoveryPreparation out;
    out.original = entry;
    out.context = current.value();
    auto steps = entry.plan.steps();
    if (steps.size() != entry.execution.steps.size())
        return Result<RecoveryPreparation>::failure(
            invalid("Original plan and journal step counts disagree."));
    PublicationDraft draft;
    draft.intent = publication.intent;
    draft.intent.context = current.value();
    draft.service = publication.service;
    draft.warnings = {"Recovery removes unchanged settings created by the interrupted publication in reverse "
                      "order. It never reopens a closed service."};
    QVector<PreparedChangeStep> reverse;
    for (qsizetype n = steps.size(); n > 0; --n) {
        const auto &step = steps[n - 1];
        const auto &state = entry.execution.steps[n - 1];
        if (state.stepId != step.setting.id)
            return Result<RecoveryPreparation>::failure(invalid("Journal step order is inconsistent."));
        if (state.state == ChangeStepState::Planned || state.state == ChangeStepState::Skipped ||
            state.state == ChangeStepState::Failed || state.state == ChangeStepState::Compensated)
            continue;
        auto inspected = backend.inspect(step, task);
        if (!inspected) {
            out.blockers << inspected.error().message;
            continue;
        }
        auto action = proposeCompensation(step, state, inspected.value());
        if (!action) {
            out.blockers << action.error().message;
            continue;
        }
        out.actions << action.value();
        if (action.value().reverse) {
            reverse << *action.value().reverse;
            draft.steps << action.value().reverse->setting;
        }
    }
    if (out.blockers.isEmpty() && !reverse.isEmpty()) {
        auto plan = NetworkChangePlan::seal(draft, ChangePurpose::Close, reverse);
        if (!plan)
            return Result<RecoveryPreparation>::failure(plan.error());
        auto document = plan.value().toJson();
        document.insert("recoveryOf", entry.plan.id().toString());
        document.insert("recoveryDigest", QString::fromLatin1(entry.plan.digest()));
        auto sealed = NetworkChangePlan::fromJson(document);
        if (!sealed)
            return Result<RecoveryPreparation>::failure(sealed.error());
        out.plan = sealed.value();
    }
    return Result<RecoveryPreparation>::success(out);
}
ChangeExecution executeRecovery(const RecoveryPreparation &prepared, const ChangeApproval &approval,
                                IChangeExecutionBackend &backend, IChangeJournal &journal,
                                const TaskContext &task) {
    ChangeExecution blocked;
    blocked.planId = prepared.original.plan.id();
    blocked.publicationId = prepared.original.plan.publicationId();
    if (!prepared.plan || !prepared.blockers.isEmpty() ||
        prepared.plan->toJson().value("recoveryOf").toString() != prepared.original.plan.id().toString() ||
        prepared.plan->toJson().value("recoveryDigest").toString().toLatin1() !=
            prepared.original.plan.digest()) {
        blocked.error = invalid("Prepare and approve a fresh recovery plan linked to the original journal.");
        return blocked;
    }
    QVector<QUuid> expected;
    for (const auto &a : prepared.actions)
        if (a.reverse)
            expected << a.reverse->setting.id;
    auto steps = prepared.plan->steps();
    if (steps.size() != expected.size()) {
        blocked.error = invalid("Recovery actions no longer match the approved plan.");
        return blocked;
    }
    for (qsizetype i = 0; i < steps.size(); ++i)
        if (steps[i].setting.id != expected[i]) {
            blocked.error = invalid("Recovery action order changed.");
            return blocked;
        }
    RecoveryJournal linked(journal, prepared);
    auto run = executeChangePlan(*prepared.plan, approval, backend, linked, task);
    auto original = prepared.original.execution;
    original.state = ChangeRunState::Uncertain;
    original.completedAt = QDateTime::currentDateTimeUtc();
    original.error = invalid("Compensation was submitted in reverse order; original-state readback must be "
                             "verified before recovery is complete.");
    journal.finish(original);
    return run;
}
} // namespace netraxis
