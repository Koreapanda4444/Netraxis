#include "WorkspaceObservation.h"
#include <QJsonArray>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Stored workspace observation is invalid.", false, "workspace_history"};
}
} // namespace
QString workspaceEventName(WorkspaceEvent event) {
    switch (event) {
    case WorkspaceEvent::Recognized:
        return "Recognized";
    case WorkspaceEvent::Selected:
        return "Selected";
    case WorkspaceEvent::Left:
        return "Left";
    case WorkspaceEvent::Disconnected:
        return "Disconnected";
    }
    return "Unknown";
}
Status WorkspaceObservation::validate() const {
    if (id.isNull() || workspaceId.isNull() || int(event) < 0 ||
        int(event) > int(WorkspaceEvent::Disconnected) || !observedAt.isValid() ||
        environmentSignature.size() != 64 ||
        QByteArray::fromHex(environmentSignature).toHex() != environmentSignature || networks.isEmpty() ||
        networks.size() > 64 || reasons.size() > 64)
        return Status::failure(invalid());
    for (const auto &network : networks) {
        auto valid = network.validate();
        if (!valid)
            return valid;
    }
    for (const auto &reason : reasons)
        if (reason.size() > 1024)
            return Status::failure(invalid());
    return success();
}
QJsonObject WorkspaceObservation::toJson() const {
    QJsonArray values, notes;
    for (const auto &network : networks)
        values.append(network.toJson());
    for (const auto &reason : reasons)
        notes.append(reason);
    return {{"type", "workspace"},
            {"version", 1},
            {"id", id.toString(QUuid::WithoutBraces)},
            {"workspace", workspaceId.toString(QUuid::WithoutBraces)},
            {"event", int(event)},
            {"at", observedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"signature", QString::fromLatin1(environmentSignature)},
            {"networks", values},
            {"reasons", notes}};
}
Result<WorkspaceObservation> WorkspaceObservation::fromJson(const QJsonObject &o) {
    if (o.value("type") != "workspace" || o.value("version").toInt() != 1 || !o.value("networks").isArray() ||
        !o.value("reasons").isArray())
        return Result<WorkspaceObservation>::failure(invalid());
    WorkspaceObservation value;
    value.id = QUuid(o.value("id").toString());
    value.workspaceId = QUuid(o.value("workspace").toString());
    value.event = static_cast<WorkspaceEvent>(o.value("event").toInt(-1));
    value.observedAt = QDateTime::fromString(o.value("at").toString(), Qt::ISODateWithMs);
    value.environmentSignature = o.value("signature").toString().toLatin1();
    for (const auto &item : o.value("networks").toArray()) {
        if (!item.isObject())
            return Result<WorkspaceObservation>::failure(invalid());
        auto network = NetworkFingerprint::fromJson(item.toObject());
        if (!network)
            return Result<WorkspaceObservation>::failure(network.error());
        value.networks.push_back(network.value());
    }
    for (const auto &item : o.value("reasons").toArray()) {
        if (!item.isString())
            return Result<WorkspaceObservation>::failure(invalid());
        value.reasons.push_back(item.toString());
    }
    auto valid = value.validate();
    return valid ? Result<WorkspaceObservation>::success(value)
                 : Result<WorkspaceObservation>::failure(valid.error());
}
} // namespace netraxis
