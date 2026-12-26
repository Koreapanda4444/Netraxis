#include "ChangeJournal.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
namespace {
QString uid(const QUuid &id) { return id.toString(QUuid::WithoutBraces); }
QString encode(const QJsonObject &o) {
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}
Error invalid() {
    return {ErrorCode::CorruptData, "Change journal record or state transition is inconsistent.", false,
            "change_journal"};
}
QJsonObject payload(const ChangeStepExecution &s) {
    QJsonArray evidence;
    for (const auto &e : s.evidence)
        evidence << e.toJson();
    QJsonObject o{{"id", s.stepId.toString()},
                  {"ordinal", s.ordinal},
                  {"state", int(s.state)},
                  {"started", s.startedAt.toUTC().toString(Qt::ISODateWithMs)},
                  {"completed", s.completedAt.toUTC().toString(Qt::ISODateWithMs)},
                  {"evidence", evidence}};
    if (s.error)
        o.insert("error", QJsonObject{{"code", int(s.error->code)},
                                      {"message", s.error->message},
                                      {"component", s.error->component}});
    return o;
}
Result<ChangeStepExecution> decode(const QByteArray &data) {
    if (data.size() > 131072)
        return Result<ChangeStepExecution>::failure(invalid());
    auto o = QJsonDocument::fromJson(data).object();
    ChangeStepExecution s;
    s.stepId = QUuid(o.value("id").toString());
    s.ordinal = o.value("ordinal").toInt(-1);
    s.state = ChangeStepState(o.value("state").toInt(-1));
    s.startedAt = QDateTime::fromString(o.value("started").toString(), Qt::ISODateWithMs);
    s.completedAt = QDateTime::fromString(o.value("completed").toString(), Qt::ISODateWithMs);
    if (s.stepId.isNull() || s.ordinal < 0 || s.ordinal > 511 || int(s.state) < 0 || int(s.state) > 9 ||
        !o.value("evidence").isArray() || o.value("evidence").toArray().size() > 16)
        return Result<ChangeStepExecution>::failure(invalid());
    for (const auto &j : o.value("evidence").toArray()) {
        auto e = Evidence::fromJson(j.toObject());
        if (!e)
            return Result<ChangeStepExecution>::failure(e.error());
        s.evidence << e.value();
    }
    if (o.contains("error")) {
        auto e = o.value("error").toObject();
        int code = e.value("code").toInt(-1);
        auto message = e.value("message").toString(), component = e.value("component").toString();
        if (code < 0 || code > int(ErrorCode::Internal) || message.size() > 4096 || component.size() > 128)
            return Result<ChangeStepExecution>::failure(invalid());
        s.error = Error{ErrorCode(code), message, false, component};
    }
    return Result<ChangeStepExecution>::success(s);
}
bool allowed(ChangeStepState a, ChangeStepState b) {
    if (a == b)
        return true;
    switch (a) {
    case ChangeStepState::Planned:
        return b == ChangeStepState::InFlight || b == ChangeStepState::Skipped ||
               b == ChangeStepState::Failed;
    case ChangeStepState::InFlight:
        return b == ChangeStepState::Applied || b == ChangeStepState::Uncertain;
    case ChangeStepState::Applied:
        return b == ChangeStepState::Verified || b == ChangeStepState::Uncertain ||
               b == ChangeStepState::Compensating;
    case ChangeStepState::Verified:
        return b == ChangeStepState::Compensating;
    case ChangeStepState::Uncertain:
        return b == ChangeStepState::Verified || b == ChangeStepState::Compensating;
    case ChangeStepState::Compensating:
        return b == ChangeStepState::Compensated || b == ChangeStepState::CompensationFailed ||
               b == ChangeStepState::Uncertain;
    case ChangeStepState::CompensationFailed:
        return b == ChangeStepState::Compensating;
    default:
        return false;
    }
}
} // namespace
SqliteChangeJournal::SqliteChangeJournal(SqliteStore &s, const QUuid &session)
    : store_(s), session_(session) {
    store_.exec("PRAGMA synchronous=FULL");
}
Status SqliteChangeJournal::durable() {
    auto v = store_.checkThread();
    if (!v)
        return v;
    QSqlQuery q(store_.database());
    if (session_.isNull() || !q.exec("PRAGMA synchronous") || !q.next() || q.value(0).toInt() != 2)
        return Status::failure({ErrorCode::Storage,
                                "Durable change journaling requires SQLite FULL synchronization.", false,
                                "change_journal"});
    return success();
}
Status SqliteChangeJournal::start(const NetworkChangePlan &p) {
    auto v = durable();
    if (!v)
        return v;
    v = p.validate();
    if (!v)
        return v;
    return store_.transaction([&]() -> Status {
        QSqlQuery owner(store_.database());
        owner.prepare("SELECT workspace_id,state FROM published_services WHERE id=?");
        owner.addBindValue(uid(p.publicationId()));
        if (!owner.exec() || !owner.next() || QUuid(owner.value(0).toString()) != p.context().workspaceId)
            return Status::failure(invalid());
        int state = owner.value(1).toInt();
        if (p.purpose() == ChangePurpose::Publish ? (state != 0 && state != 1) : state != 3)
            return Status::failure(invalid());
        QSqlQuery q(store_.database());
        q.prepare("INSERT INTO "
                  "change_runs(id,publication_id,workspace_id,owner_session,plan_digest,state,created_at,"
                  "updated_at,plan_payload,result_payload) VALUES(?,?,?,?,?,1,?,?,?,'{}')");
        q.addBindValue(uid(p.id()));
        q.addBindValue(uid(p.publicationId()));
        q.addBindValue(uid(p.context().workspaceId));
        q.addBindValue(uid(session_));
        q.addBindValue(p.digest());
        auto now = QDateTime::currentMSecsSinceEpoch();
        q.addBindValue(now);
        q.addBindValue(now);
        q.addBindValue(encode(p.toJson()));
        if (!q.exec())
            return Status::failure(storageError("Start durable change journal"));
        int ordinal = 0;
        for (const auto &step : p.steps()) {
            ChangeStepExecution s;
            s.stepId = step.setting.id;
            s.ordinal = ordinal++;
            q.prepare("INSERT INTO change_steps(run_id,id,ordinal,state,payload) VALUES(?,?,?,0,?)");
            q.addBindValue(uid(p.id()));
            q.addBindValue(uid(s.stepId));
            q.addBindValue(s.ordinal);
            q.addBindValue(encode(payload(s)));
            if (!q.exec())
                return Status::failure(storageError("Initialize change step journal"));
        }
        return success();
    });
}
Status SqliteChangeJournal::record(const QUuid &id, const ChangeStepExecution &s) {
    auto v = durable();
    if (!v)
        return v;
    auto checked = decode(encode(payload(s)).toUtf8());
    if (!checked)
        return Status::failure(checked.error());
    return store_.savepoint([&]() -> Status {
        QSqlQuery q(store_.database());
        q.prepare(
            "SELECT change_steps.state,change_steps.ordinal,change_runs.owner_session FROM change_steps JOIN "
            "change_runs ON change_runs.id=change_steps.run_id WHERE run_id=? AND change_steps.id=?");
        q.addBindValue(uid(id));
        q.addBindValue(uid(s.stepId));
        if (!q.exec() || !q.next() || q.value(1).toInt() != s.ordinal ||
            QUuid(q.value(2).toString()) != session_ ||
            !allowed(ChangeStepState(q.value(0).toInt()), s.state))
            return Status::failure(invalid());
        q.prepare("UPDATE change_steps SET state=?,payload=? WHERE run_id=? AND id=?");
        q.addBindValue(int(s.state));
        q.addBindValue(encode(payload(s)));
        q.addBindValue(uid(id));
        q.addBindValue(uid(s.stepId));
        if (!q.exec() || q.numRowsAffected() != 1)
            return Status::failure(storageError("Checkpoint change step"));
        q.prepare("INSERT INTO change_events(run_id,step_id,state,at,payload) VALUES(?,?,?,?,?)");
        q.addBindValue(uid(id));
        q.addBindValue(uid(s.stepId));
        q.addBindValue(int(s.state));
        q.addBindValue(QDateTime::currentMSecsSinceEpoch());
        q.addBindValue(encode(payload(s)));
        return q.exec() ? success() : Status::failure(storageError("Append change event"));
    });
}
Status SqliteChangeJournal::finish(const ChangeExecution &run) {
    auto v = durable();
    if (!v)
        return v;
    if (int(run.state) < 0 || int(run.state) > 6 || run.planId.isNull() || run.publicationId.isNull())
        return Status::failure(invalid());
    QJsonObject result{{"completed", run.completedAt.toUTC().toString(Qt::ISODateWithMs)}};
    if (run.error)
        result.insert("error", QJsonObject{{"code", int(run.error->code)},
                                           {"message", run.error->message.left(4096)},
                                           {"component", run.error->component.left(128)}});
    QSqlQuery q(store_.database());
    q.prepare("UPDATE change_runs SET state=?,updated_at=?,result_payload=? WHERE id=? AND publication_id=? "
              "AND owner_session=?");
    q.addBindValue(int(run.state));
    q.addBindValue(QDateTime::currentMSecsSinceEpoch());
    q.addBindValue(encode(result));
    q.addBindValue(uid(run.planId));
    q.addBindValue(uid(run.publicationId));
    q.addBindValue(uid(session_));
    return q.exec() && q.numRowsAffected() == 1 ? success()
                                                : Status::failure(storageError("Finish change journal"));
}
Result<ChangeJournalEntry> SqliteChangeJournal::get(const QUuid &id) {
    auto v = store_.checkThread();
    if (!v)
        return Result<ChangeJournalEntry>::failure(v.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT "
              "publication_id,workspace_id,plan_digest,state,created_at,updated_at,plan_payload,result_"
              "payload FROM change_runs WHERE id=?");
    q.addBindValue(uid(id));
    if (!q.exec() || !q.next())
        return Result<ChangeJournalEntry>::failure(storageError("Read change journal"));
    auto bytes = q.value(6).toByteArray();
    if (bytes.size() > 2 * 1024 * 1024)
        return Result<ChangeJournalEntry>::failure(invalid());
    auto p = NetworkChangePlan::fromJson(QJsonDocument::fromJson(bytes).object());
    int state = q.value(3).toInt();
    if (!p || p.value().id() != id || p.value().publicationId() != QUuid(q.value(0).toString()) ||
        p.value().context().workspaceId != QUuid(q.value(1).toString()) ||
        p.value().digest() != q.value(2).toByteArray() || state < 0 || state > 6)
        return Result<ChangeJournalEntry>::failure(invalid());
    ChangeJournalEntry out;
    out.plan = p.value();
    out.execution.planId = id;
    out.execution.publicationId = p.value().publicationId();
    out.execution.state = ChangeRunState(state);
    out.execution.startedAt = QDateTime::fromMSecsSinceEpoch(q.value(4).toLongLong()).toUTC();
    auto result = QJsonDocument::fromJson(q.value(7).toByteArray()).object();
    out.execution.completedAt =
        QDateTime::fromString(result.value("completed").toString(), Qt::ISODateWithMs);
    if (result.contains("error")) {
        auto e = result.value("error").toObject();
        int code = e.value("code").toInt(-1);
        if (code < 0 || code > int(ErrorCode::Internal))
            return Result<ChangeJournalEntry>::failure(invalid());
        out.execution.error = Error{ErrorCode(code), e.value("message").toString().left(4096), false,
                                    e.value("component").toString().left(128)};
    }
    q.prepare("SELECT id,ordinal,state,payload FROM change_steps WHERE run_id=? ORDER BY ordinal");
    q.addBindValue(uid(id));
    if (!q.exec())
        return Result<ChangeJournalEntry>::failure(storageError("Read change steps"));
    auto steps = out.plan.steps();
    while (q.next()) {
        auto s = decode(q.value(3).toByteArray());
        if (!s || out.execution.steps.size() >= steps.size() ||
            s.value().ordinal != out.execution.steps.size() ||
            s.value().stepId != QUuid(q.value(0).toString()) || s.value().ordinal != q.value(1).toInt() ||
            int(s.value().state) != q.value(2).toInt() ||
            s.value().stepId != steps[s.value().ordinal].setting.id)
            return Result<ChangeJournalEntry>::failure(invalid());
        out.execution.steps << s.value();
    }
    if (out.execution.steps.size() != steps.size())
        return Result<ChangeJournalEntry>::failure(invalid());
    return Result<ChangeJournalEntry>::success(out);
}
Result<QVector<ChangeJournalEntry>> SqliteChangeJournal::history(const QUuid &workspace, int limit,
                                                                 bool unresolved) {
    auto v = store_.checkThread();
    if (!v)
        return Result<QVector<ChangeJournalEntry>>::failure(v.error());
    if (workspace.isNull() || limit < 1 || limit > 100)
        return Result<QVector<ChangeJournalEntry>>::failure(invalid());
    QSqlQuery q(store_.database());
    q.prepare("SELECT id FROM change_runs WHERE workspace_id=? " +
              QString(unresolved ? "AND state IN(1,3,4,6) " : "") + "ORDER BY updated_at DESC LIMIT ?");
    q.addBindValue(uid(workspace));
    q.addBindValue(limit);
    if (!q.exec())
        return Result<QVector<ChangeJournalEntry>>::failure(storageError("List change journals"));
    QVector<QUuid> ids;
    while (q.next())
        ids << QUuid(q.value(0).toString());
    QVector<ChangeJournalEntry> out;
    for (const auto &id : ids) {
        auto e = get(id);
        if (!e)
            return Result<QVector<ChangeJournalEntry>>::failure(e.error());
        out << e.value();
    }
    return Result<QVector<ChangeJournalEntry>>::success(out);
}
Status SqliteChangeJournal::recoverInterrupted(const QUuid &workspace, bool includeCurrent) {
    auto v = durable();
    if (!v)
        return v;
    return store_.transaction([&]() -> Status {
        QSqlQuery q(store_.database());
        q.prepare("SELECT id FROM change_runs WHERE workspace_id=? AND (owner_session<>? OR ?=1) AND state "
                  "IN(1,3,4,6)");
        q.addBindValue(uid(workspace));
        q.addBindValue(uid(session_));
        q.addBindValue(includeCurrent ? 1 : 0);
        if (!q.exec())
            return Status::failure(storageError("Find interrupted changes"));
        QVector<QUuid> ids;
        while (q.next())
            ids << QUuid(q.value(0).toString());
        for (const auto &id : ids) {
            auto entry = get(id);
            if (!entry)
                return Status::failure(entry.error());
            q.prepare("UPDATE change_runs SET owner_session=?,state=4,updated_at=? WHERE id=?");
            q.addBindValue(uid(session_));
            q.addBindValue(QDateTime::currentMSecsSinceEpoch());
            q.addBindValue(uid(id));
            if (!q.exec())
                return Status::failure(storageError("Claim interrupted journal"));
            for (auto step : entry.value().execution.steps)
                if (step.state == ChangeStepState::InFlight || step.state == ChangeStepState::Compensating) {
                    step.state = step.state == ChangeStepState::InFlight
                                     ? ChangeStepState::Uncertain
                                     : ChangeStepState::CompensationFailed;
                    step.error = Error{ErrorCode::Conflict,
                                       "The previous process ended before final state was verified. Readback "
                                       "is required; no write is retried automatically.",
                                       false, "change_journal"};
                    v = record(id, step);
                    if (!v)
                        return v;
                }
        }
        return success();
    });
}
} // namespace netraxis
