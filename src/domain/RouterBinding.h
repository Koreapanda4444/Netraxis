#pragma once
#include "DeviceModels.h"
#include <QJsonObject>
namespace netraxis {
struct RouterIdentityBinding {
    QUuid routerId;
    QString adapterId, stableDeviceId, manufacturer, model;
    QByteArray networkSignature, profileRevision, certificateSha256;
    QDateTime approvedAt;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<RouterIdentityBinding> fromJson(const QJsonObject &json);
};
} // namespace netraxis
