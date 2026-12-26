#include "TopologyStore.h"
#include <QSqlQuery>
#include <QJsonDocument>
namespace netraxis {
Status TopologyStore::save(const TopologyGraph &g) {
    auto v = g.validate();
    if (!v)
        return v;
    v = store_.checkThread();
    if (!v)
        return v;
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO observations(id,subject_id,observed_at,payload,workspace_id) VALUES(?,?,?,?,?)");
    q.addBindValue(g.id.toString(QUuid::WithoutBraces));
    q.addBindValue(g.workspaceId.toString(QUuid::WithoutBraces));
    q.addBindValue(g.capturedAt.toMSecsSinceEpoch());
    q.addBindValue(QString::fromUtf8(QJsonDocument(g.toJson()).toJson(QJsonDocument::Compact)));
    q.addBindValue(g.workspaceId.toString(QUuid::WithoutBraces));
    return q.exec() ? success() : Status::failure(storageError("Save topology graph"));
}
Result<QVector<TopologyGraph>> TopologyStore::history(const QUuid &workspace, int limit) {
    auto v = store_.checkThread();
    if (!v)
        return Result<QVector<TopologyGraph>>::failure(v.error());
    if (workspace.isNull() || limit < 1 || limit > 100)
        return Result<QVector<TopologyGraph>>::failure(
            {ErrorCode::InvalidInput, "Choose a workspace and 1–100 graph records.", false, "topology"});
    QSqlQuery q(store_.database());
    q.prepare("SELECT id,payload FROM observations WHERE workspace_id=? AND "
              "json_extract(payload,'$.type')='topology-v1' ORDER BY observed_at DESC,id DESC LIMIT ?");
    q.addBindValue(workspace.toString(QUuid::WithoutBraces));
    q.addBindValue(limit);
    if (!q.exec())
        return Result<QVector<TopologyGraph>>::failure(storageError("Read topology history"));
    QVector<TopologyGraph> out;
    while (q.next()) {
        auto data = q.value(1).toByteArray();
        if (data.size() > 4 * 1024 * 1024)
            return Result<QVector<TopologyGraph>>::failure(
                {ErrorCode::CorruptData, "Topology history exceeds the supported size.", false, "topology"});
        auto g = TopologyGraph::fromJson(QJsonDocument::fromJson(data).object());
        if (!g || g.value().workspaceId != workspace || g.value().id != QUuid(q.value(0).toString()))
            return Result<QVector<TopologyGraph>>::failure(
                {ErrorCode::CorruptData, "Topology history has inconsistent ownership.", false, "topology"});
        out << g.value();
    }
    return Result<QVector<TopologyGraph>>::success(out);
}
} // namespace netraxis
