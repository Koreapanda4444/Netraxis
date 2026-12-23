#pragma once
#include "OpenWrtData.h"
#include "CapabilityCache.h"
namespace netraxis {
struct OpenWrtChangePlan {
    QUuid id, routerId;
    QString resource, config, section, type, action, firmware;
    QJsonObject values, before, after;
    QByteArray target, configDigest;
    QDateTime createdAt, expiresAt;
    QDeadlineTimer expiry;
};
QByteArray openWrtRecoveryScope(const RouterCall &);
QByteArray openWrtTarget(const RouterCall &);
QByteArray openWrtConfigDigest(const QJsonObject &);
bool openWrtMutationAllowed(const RouterCall &, const QString &config, const OpenWrtMethods &);
QVector<RouterSettingSchema> openWrtSchemas(const RouterCall &, const RouterIdentity &,
                                            const OpenWrtMethods &,
                                            const QMap<QString, QJsonObject> &configs);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::OpenWrtChangePlan)
