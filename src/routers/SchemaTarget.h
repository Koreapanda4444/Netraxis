#pragma once
#include "CapabilityCache.h"
namespace netraxis {
struct RouterSchemaTarget {
    QUuid routerId, workspaceId;
    QString adapterId, schemaId, schemaRevision, capabilityRevision;
    QString manufacturer, model, firmware;
    QByteArray environmentSignature, profileRevision;
    quint64 sessionEpoch = 0;
    bool operator==(const RouterSchemaTarget &) const = default;
};
RouterSchemaTarget schemaTarget(const RouterCall &call, const RouterProbeReport &report,
                                const RouterSettingSchema &schema);
Result<QJsonObject> validateRouterDraft(const RouterSchemaTarget &draftTarget, const RouterCall &current,
                                        const RouterProbeReport &report, const RouterSettingSchema &schema,
                                        const QJsonObject &values);
} // namespace netraxis
