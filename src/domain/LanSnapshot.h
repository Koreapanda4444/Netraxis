#pragma once
#include "LanModels.h"
namespace netraxis {
enum class EchoOutcome { Responded, NoReply, Unreachable };
struct EchoSample {
    EchoOutcome outcome = EchoOutcome::NoReply;
    QDateTime measuredAt;
    std::optional<double> roundTripMs;
    QString detail, source;
    Status validate() const;
};
struct LanWorkspaceSnapshot {
    QUuid workspaceId, interfaceId;
    QByteArray environmentSignature;
    QString scopeKey, event;
    QDateTime capturedAt, recordedAt;
    QVector<LanDeviceObservation> devices;
    Status validate() const;
    QJsonObject toJson() const;
};
struct DeviceEchoObservation {
    QUuid workspaceId, deviceId;
    QByteArray environmentSignature;
    std::optional<IpAddress> address;
    EchoSample sample;
    Status validate() const;
    QJsonObject toJson() const;
};
} // namespace netraxis
