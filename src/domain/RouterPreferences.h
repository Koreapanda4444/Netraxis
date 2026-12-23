#pragma once
#include "DeviceModels.h"
#include <QJsonObject>
namespace netraxis {
struct RouterPreferences {
    QUuid routerId;
    QString alias, principal;
    bool enabled = true, autoReconnect = false, autoReauthenticate = false;
    bool allowHttpCredentials = false;
    QDateTime lastSynchronizedAt;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<RouterPreferences> fromJson(const QJsonObject &json);
};
} // namespace netraxis
