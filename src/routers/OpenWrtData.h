#pragma once
#include "OpenWrtRpc.h"
namespace netraxis {
Evidence openWrtEvidence(const RouterCall &, const QString &method, Availability = Availability::ReadOnly);
Result<RouterIdentity> normalizeOpenWrtIdentity(const RouterCall &, const QJsonObject &);
Result<QJsonObject> publicOpenWrtConfig(const QString &config, const QJsonObject &values,
                                        const QStringList &types = {});
Result<QJsonObject> normalizeOpenWrtLeases(const RouterCall &, const QJsonObject &);
Result<QJsonObject> publicOpenWrtRuntime(const QJsonObject &);
bool supportedOpenWrtWrites(const RouterIdentity &);
} // namespace netraxis
