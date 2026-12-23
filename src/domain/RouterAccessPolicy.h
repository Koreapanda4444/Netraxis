#pragma once
#include "core/Result.h"
#include <QJsonObject>
namespace netraxis {
struct RouterAccessPolicy {
    bool allowHttpCredentials = false;
    QByteArray pinnedCertificateSha256, customCaPem;
    int timeoutMs = 3000;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<RouterAccessPolicy> fromJson(const QJsonObject &json);
};
} // namespace netraxis
