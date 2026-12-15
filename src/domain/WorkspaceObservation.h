#pragma once
#include "WorkspaceFingerprint.h"
namespace netraxis {
enum class WorkspaceEvent { Recognized, Selected, Left, Disconnected };
struct WorkspaceObservation {
    QUuid id, workspaceId;
    WorkspaceEvent event = WorkspaceEvent::Recognized;
    QDateTime observedAt;
    QByteArray environmentSignature;
    QVector<NetworkFingerprint> networks;
    QStringList reasons;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<WorkspaceObservation> fromJson(const QJsonObject &object);
};
QString workspaceEventName(WorkspaceEvent event);
} // namespace netraxis
