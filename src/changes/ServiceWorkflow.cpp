#include "ServiceWorkflow.h"
#include "platform/base/PlatformFactory.h"
#include "storage/Schema.h"
#include <QSqlQuery>
namespace netraxis {
namespace {
Error invalid(const QString &s) { return {ErrorCode::Conflict, s, false, "service_workflow"}; }
Status openStore(SqliteStore &store, const QString &path) {
    auto v = store.open(path);
    if (!v)
        return v;
    QSqlQuery q(store.database());
    if (!q.exec("PRAGMA user_version") || !q.next() || q.value(0).toInt() != Schema::Version)
        return Status::failure(invalid(
            "The application database schema changed. Reopen the application before applying a plan."));
    return success();
}
Status noUncertainSettings(SqliteStore &store, const QUuid &publication) {
    QSqlQuery q(store.database());
    q.prepare("SELECT COUNT(*) FROM change_steps JOIN change_runs ON change_runs.id=change_steps.run_id "
              "WHERE publication_id=? AND change_steps.state IN(1,2,5,6,8)");
    q.addBindValue(publication.toString(QUuid::WithoutBraces));
    if (!q.exec() || !q.next())
        return Status::failure(storageError("Check unresolved publication mutations"));
    return q.value(0).toInt() == 0
               ? success()
               : Status::failure(invalid("This publication has uncertain mutations. Inspect and recover its "
                                         "journal before Close."));
}
Status markRestored(PublishedServiceStore &store, const RecoveryPreparation &prepared,
                    const RecoveryVerification &verified) {
    if (!verified.complete)
        return Status::failure(invalid(verified.failures.join('\n')));
    auto p = store.get(prepared.original.plan.publicationId());
    if (!p)
        return Status::failure(p.error());
    if (p.value().state != PublicationState::Closing) {
        auto v = store.transition(p.value().intent.id, PublicationState::Closing);
        if (!v)
            return v;
    }
    for (const auto &r : p.value().receipts) {
        if (r.removed)
            continue;
        auto read = verified.restoration.constFind(r.setting.id);
        if (read != verified.restoration.cend() && read->matched && !read->evidence.isEmpty()) {
            auto v = store.removed(p.value().intent.id, r.setting.id, read->evidence.first());
            if (!v)
                return v;
        }
    }
    return store.transition(p.value().intent.id, PublicationState::Closed);
}
class PublicationJournal : public IChangeJournal {
  public:
    PublicationJournal(SqliteStore &s, SqliteChangeJournal &j, PublishedServiceStore &p,
                       const NetworkChangePlan &plan)
        : store_(s), journal_(j), published_(p), plan_(plan) {}
    Status start(const NetworkChangePlan &p) override { return journal_.start(p); }
    Status record(const QUuid &id, const ChangeStepExecution &event) override {
        return store_.savepoint([&]() -> Status {
            auto v = journal_.record(id, event);
            if (!v || event.state != ChangeStepState::Verified || id != plan_.id())
                return v;
            const PreparedChangeStep *step = nullptr;
            auto steps = plan_.steps();
            for (const auto &s : steps)
                if (s.setting.id == event.stepId)
                    step = &s;
            if (!step || event.evidence.isEmpty())
                return Status::failure(invalid("Verified step lacks linked ownership evidence."));
            if (plan_.purpose() == ChangePurpose::Publish) {
                ChangeVerification verified;
                verified.matched = true;
                verified.actual = step->after;
                verified.actualDigest = publicationDigest(step->after);
                verified.evidence = event.evidence;
                auto receipt = verifiedSettingReceipt(*step, verified);
                return receipt ? published_.append(plan_.publicationId(), receipt.value())
                               : Status::failure(receipt.error());
            }
            auto publication = published_.get(plan_.publicationId());
            if (!publication)
                return Status::failure(publication.error());
            auto receiptId = QUuid(step->setting.desired.value("receiptId").toString());
            for (const auto &r : publication.value().receipts)
                if (r.setting.id == receiptId)
                    return published_.removed(plan_.publicationId(), receiptId, event.evidence.first());
            return plan_.toJson().contains("recoveryOf")
                       ? success()
                       : Status::failure(invalid("Close step has no matching managed setting receipt."));
        });
    }
    Status finish(const ChangeExecution &r) override { return journal_.finish(r); }

  private:
    SqliteStore &store_;
    SqliteChangeJournal &journal_;
    PublishedServiceStore &published_;
    const NetworkChangePlan &plan_;
};
Status duplicatePublication(SqliteStore &store, PublishedServiceStore &published, const ListeningService &s,
                            const ServicePublishIntent &i) {
    QSqlQuery q(store.database());
    if (!q.exec("SELECT id FROM published_services WHERE state<>4 LIMIT 501"))
        return Status::failure(storageError("Check existing publication ownership"));
    QVector<QUuid> ids;
    while (q.next())
        ids << QUuid(q.value(0).toString());
    if (ids.size() > 500)
        return Status::failure(invalid("Too many active publication records to verify exclusive ownership."));
    quint16 port = 0;
    for (const auto &e : s.listeners)
        if (e.id == i.endpointId)
            port = e.port;
    for (const auto &id : ids) {
        auto p = published.get(id);
        if (!p)
            return Status::failure(p.error());
        if (p.value().service.hostId != s.hostId)
            continue;
        for (const auto &e : p.value().service.listeners)
            if (e.id == p.value().intent.endpointId && e.transport == i.transport && e.port == port)
                return Status::failure(invalid("An active publication already manages this host port. Close "
                                               "or recover it before creating another publication."));
    }
    return success();
}
} // namespace
Result<PreparedServiceWorkflow> prepareServiceWorkflow(const ServiceWorkflowRequest &r,
                                                       const TaskContext &t) {
    SqliteStore db;
    auto opened = openStore(db, r.databasePath);
    if (!opened)
        return Result<PreparedServiceWorkflow>::failure(opened.error());
    auto platform = createNetworkPlatform();
    if (!platform)
        return Result<PreparedServiceWorkflow>::failure(platform.error());
    NativeChangeBackend backend(platform.value(), r.context, r.alive, r.routers);
    SqliteChangeJournal journal(db, r.runtimeSession);
    PublishedServiceStore published(db);
    PreparedServiceWorkflow out;
    out.request = r;
    PublicationDraft draft;
    if (r.mode == ServiceWorkflowMode::Publish) {
        backend.publication(r.intent);
        auto inputs = backend.publicationInputs(r.profiles, r.publicIp, t);
        if (!inputs)
            return Result<PreparedServiceWorkflow>::failure(inputs.error());
        auto inventory = buildServiceInventory(inputs.value().snapshot);
        if (!inventory)
            return Result<PreparedServiceWorkflow>::failure(inventory.error());
        bool found = false;
        for (const auto &s : inventory.value().services)
            if (s.id == r.intent.serviceId) {
                out.service = s;
                found = true;
            }
        if (!found)
            return Result<PreparedServiceWorkflow>::failure(
                invalid("The selected service changed. Refresh listeners before preparing a new intent."));
        auto duplicate = duplicatePublication(db, published, out.service, r.intent);
        if (!duplicate)
            return Result<PreparedServiceWorkflow>::failure(duplicate.error());
        draft = planServicePublication(r.intent, out.service, inputs.value());
    } else if (r.mode == ServiceWorkflowMode::Close) {
        auto interrupted = journal.recoverInterrupted(r.context.workspaceId);
        if (!interrupted)
            return Result<PreparedServiceWorkflow>::failure(interrupted.error());
        auto p = published.get(r.publicationId);
        if (!p)
            return Result<PreparedServiceWorkflow>::failure(p.error());
        auto known = noUncertainSettings(db, r.publicationId);
        if (!known)
            return Result<PreparedServiceWorkflow>::failure(known.error());
        auto observed = backend.managedResources(p.value(), t);
        if (!observed)
            return Result<PreparedServiceWorkflow>::failure(observed.error());
        draft = planServiceClose(p.value(), r.context, observed.value());
        out.service = p.value().service;
    } else {
        auto interrupted = journal.recoverInterrupted(r.context.workspaceId, true);
        if (!interrupted)
            return Result<PreparedServiceWorkflow>::failure(interrupted.error());
        auto entry = journal.get(r.recoveryRunId);
        if (!entry)
            return Result<PreparedServiceWorkflow>::failure(entry.error());
        auto p = published.get(entry.value().plan.publicationId());
        if (!p)
            return Result<PreparedServiceWorkflow>::failure(p.error());
        auto recovery = prepareRecovery(entry.value(), p.value(), backend, t);
        if (!recovery)
            return Result<PreparedServiceWorkflow>::failure(recovery.error());
        out.recovery = recovery.value();
        out.messages = recovery.value().blockers;
        out.service = p.value().service;
        out.plan = recovery.value().plan;
        if (out.messages.isEmpty() && !out.plan) {
            auto closing = published.transition(p.value().intent.id, PublicationState::Closing);
            if (!closing && p.value().state == PublicationState::Preparing) {
                auto uncertain = published.transition(p.value().intent.id, PublicationState::Uncertain);
                if (uncertain)
                    closing = published.transition(p.value().intent.id, PublicationState::Closing);
            }
            if (!closing)
                return Result<PreparedServiceWorkflow>::failure(closing.error());
            auto verified = verifyRecovery(*out.recovery, backend, journal, t);
            auto saved = markRestored(published, *out.recovery, verified);
            if (!saved)
                return Result<PreparedServiceWorkflow>::failure(saved.error());
            out.reconciled = true;
            out.messages << "Original states were already present. Fresh readback reconciled the journal; no "
                            "network mutation was submitted.";
            return Result<PreparedServiceWorkflow>::success(out);
        }
        if (out.plan)
            out.preflight = runChangePreflight(*out.plan, backend, t);
        return Result<PreparedServiceWorkflow>::success(out);
    }
    out.messages = draft.blockers;
    out.messages += draft.warnings;
    if (!draft.blockers.isEmpty())
        return Result<PreparedServiceWorkflow>::success(out);
    if (draft.steps.isEmpty())
        return Result<PreparedServiceWorkflow>::failure(
            invalid("No owned changes remain. Inspect publication history before preparing another action."));
    QVector<PreparedChangeStep> prepared;
    for (const auto &step : draft.steps) {
        auto p = backend.prepare(step, t);
        if (!p)
            return Result<PreparedServiceWorkflow>::failure(p.error());
        prepared << p.value();
    }
    auto plan = NetworkChangePlan::seal(
        draft, r.mode == ServiceWorkflowMode::Publish ? ChangePurpose::Publish : ChangePurpose::Close,
        prepared);
    if (!plan)
        return Result<PreparedServiceWorkflow>::failure(plan.error());
    out.plan = plan.value();
    out.preflight = runChangePreflight(*out.plan, backend, t);
    return Result<PreparedServiceWorkflow>::success(out);
}
Result<ChangeExecution> executeServiceWorkflow(const PreparedServiceWorkflow &prepared,
                                               const ChangeApproval &approval, const TaskContext &t) {
    if (!prepared.plan)
        return Result<ChangeExecution>::failure(invalid("Prepare a concrete network change preview first."));
    const auto &r = prepared.request;
    auto checked = approval.check(*prepared.plan);
    if (!checked)
        return Result<ChangeExecution>::failure(checked.error());
    SqliteStore db;
    auto opened = openStore(db, r.databasePath);
    if (!opened)
        return Result<ChangeExecution>::failure(opened.error());
    auto platform = createNetworkPlatform();
    if (!platform)
        return Result<ChangeExecution>::failure(platform.error());
    NativeChangeBackend backend(platform.value(), r.context, r.alive, r.routers);
    if (r.mode == ServiceWorkflowMode::Publish)
        backend.publication(r.intent);
    PublishedServiceStore published(db);
    SqliteChangeJournal journal(db, r.runtimeSession);
    if (r.mode == ServiceWorkflowMode::Publish) {
        auto duplicate = duplicatePublication(db, published, prepared.service, r.intent);
        if (!duplicate)
            return Result<ChangeExecution>::failure(duplicate.error());
        auto created = published.create(r.intent, prepared.service);
        if (!created)
            return Result<ChangeExecution>::failure(created.error());
    } else {
        auto p = published.get(prepared.plan->publicationId());
        if (!p)
            return Result<ChangeExecution>::failure(p.error());
        if (p.value().intent.context.workspaceId != r.context.workspaceId ||
            p.value().intent.context.environmentSignature != r.context.environmentSignature)
            return Result<ChangeExecution>::failure(
                invalid("Publication ownership belongs to another network."));
        if (p.value().state == PublicationState::Preparing) {
            auto uncertain = published.transition(p.value().intent.id, PublicationState::Uncertain);
            if (!uncertain)
                return Result<ChangeExecution>::failure(uncertain.error());
        }
        auto closing = published.transition(p.value().intent.id, PublicationState::Closing);
        if (!closing)
            return Result<ChangeExecution>::failure(closing.error());
    }
    PublicationJournal atomic(db, journal, published, *prepared.plan);
    ChangeExecution execution;
    if (r.mode == ServiceWorkflowMode::Recover) {
        if (!prepared.recovery)
            return Result<ChangeExecution>::failure(invalid("Recovery parent journal is unavailable."));
        execution = executeRecovery(*prepared.recovery, approval, backend, atomic, t);
        auto verified = verifyRecovery(*prepared.recovery, backend, journal, t);
        auto restored = markRestored(published, *prepared.recovery, verified);
        if (!restored) {
            published.transition(prepared.plan->publicationId(), PublicationState::Uncertain);
            execution.state = ChangeRunState::RecoveryFailed;
            execution.error = restored.error();
        } else
            execution.state = ChangeRunState::Recovered;
        return Result<ChangeExecution>::success(execution);
    }
    execution = executeChangePlan(*prepared.plan, approval, backend, atomic, t);
    Status state = success();
    if (execution.state == ChangeRunState::Completed)
        state = published.transition(prepared.plan->publicationId(), r.mode == ServiceWorkflowMode::Publish
                                                                         ? PublicationState::Published
                                                                         : PublicationState::Closed);
    else if (execution.state == ChangeRunState::Uncertain)
        state = published.transition(prepared.plan->publicationId(), PublicationState::Uncertain);
    else {
        auto p = published.get(prepared.plan->publicationId());
        if (p && p.value().receipts.isEmpty() && execution.state == ChangeRunState::Blocked)
            state = published.transition(p.value().intent.id, PublicationState::Closed);
    }
    if (!state) {
        execution.state = ChangeRunState::Uncertain;
        execution.error = state.error();
        journal.finish(execution);
    }
    return Result<ChangeExecution>::success(execution);
}
} // namespace netraxis
