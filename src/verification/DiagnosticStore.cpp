#include "DiagnosticStore.h"
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
Status DiagnosticStore::save(const DiagnosticRun &r) {
    auto v = store_.checkThread();
    if (!v)
        return v;
    v = r.validate();
    if (!v)
        return v;
    auto bytes = QJsonDocument(r.toJson()).toJson(QJsonDocument::Compact);
    if (bytes.size() > 2 * 1024 * 1024)
        return Status::failure({ErrorCode::InvalidInput, "Diagnostic snapshot exceeds the supported size.",
                                false, "diagnostic_store"});
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO observations(id,subject_id,observed_at,payload,workspace_id) VALUES(?,?,?,?,?)");
    q.addBindValue(r.id.toString(QUuid::WithoutBraces));
    q.addBindValue(r.context.workspaceId.toString(QUuid::WithoutBraces));
    q.addBindValue(r.completedAt.toMSecsSinceEpoch());
    q.addBindValue(QString::fromUtf8(bytes));
    q.addBindValue(r.context.workspaceId.toString(QUuid::WithoutBraces));
    return q.exec() ? success() : Status::failure(storageError("Save diagnostic snapshot"));
}
Result<QVector<DiagnosticRun>> DiagnosticStore::history(const QUuid &workspace, int limit) {
    auto v = store_.checkThread();
    if (!v)
        return Result<QVector<DiagnosticRun>>::failure(v.error());
    if (workspace.isNull() || limit < 1 || limit > 100)
        return Result<QVector<DiagnosticRun>>::failure({ErrorCode::InvalidInput,
                                                        "Choose a workspace and a bounded history length.",
                                                        false, "diagnostic_store"});
    QSqlQuery q(store_.database());
    q.prepare("SELECT id,payload FROM observations WHERE workspace_id=? AND "
              "json_extract(payload,'$.type')='verification-v1' ORDER BY observed_at DESC,id DESC LIMIT ?");
    q.addBindValue(workspace.toString(QUuid::WithoutBraces));
    q.addBindValue(limit);
    if (!q.exec())
        return Result<QVector<DiagnosticRun>>::failure(storageError("Read diagnostic history"));
    QVector<DiagnosticRun> out;
    while (q.next()) {
        auto data = q.value(1).toByteArray();
        if (data.size() > 2 * 1024 * 1024)
            return Result<QVector<DiagnosticRun>>::failure({ErrorCode::CorruptData,
                                                            "Diagnostic history exceeds its bounds.", false,
                                                            "diagnostic_store"});
        auto r = DiagnosticRun::fromJson(QJsonDocument::fromJson(data).object());
        if (!r || r.value().id != QUuid(q.value(0).toString()) || r.value().context.workspaceId != workspace)
            return Result<QVector<DiagnosticRun>>::failure({ErrorCode::CorruptData,
                                                            "Diagnostic history has inconsistent provenance.",
                                                            false, "diagnostic_store"});
        out << r.value();
    }
    return Result<QVector<DiagnosticRun>>::success(out);
}
} // namespace netraxis
