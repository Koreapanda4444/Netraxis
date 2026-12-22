#include "SchemaTarget.h"
namespace netraxis {
RouterSchemaTarget schemaTarget(const RouterCall &call, const RouterProbeReport &report,
                                const RouterSettingSchema &schema) {
    return {call.profile.id,
            call.workspace.workspaceId,
            call.profile.adapterId,
            schema.id,
            schema.revision,
            report.revision,
            report.identity.manufacturer,
            report.identity.model,
            report.identity.firmware,
            call.workspace.environmentSignature,
            capabilityCacheKey(call).profileRevision,
            call.sessionEpoch};
}
Result<QJsonObject> validateRouterDraft(const RouterSchemaTarget &draftTarget, const RouterCall &current,
                                        const RouterProbeReport &report, const RouterSettingSchema &schema,
                                        const QJsonObject &values) {
    auto mismatch = [](const QString &reason) {
        return Result<QJsonObject>::failure({ErrorCode::Conflict, reason, false, "router_schema"});
    };
    auto valid = validateRouterCall(current);
    if (!valid)
        return Result<QJsonObject>::failure(valid.error());
    valid = report.validate(current.profile.id);
    if (!valid)
        return Result<QJsonObject>::failure(valid.error());
    if (draftTarget != schemaTarget(current, report, schema) || schema.adapterId != current.profile.adapterId)
        return mismatch("This draft belongs to a different router, schema, firmware, session or network. "
                        "Create a fresh draft.");
    auto supplied = std::find_if(report.schemas.cbegin(), report.schemas.cend(), [&](const auto &candidate) {
        return candidate.id == schema.id && candidate.revision == schema.revision &&
               candidate.adapterId == schema.adapterId;
    });
    if (supplied == report.schemas.cend())
        return mismatch("This schema was not reported by the selected router adapter.");
    auto capability = std::find_if(report.capabilities.cbegin(), report.capabilities.cend(),
                                   [&](const auto &item) { return item.kind == supplied->capability; });
    if (capability == report.capabilities.cend() || !capability->canWrite || !capability->evidence ||
        capability->evidence->freshness() != Freshness::Fresh ||
        capability->state.availability != Availability::Supported ||
        (capability->state.verification != Verification::Healthy &&
         capability->state.verification != Verification::Degraded))
        return mismatch("A fresh, verified writable capability is required for this draft.");
    if (!supplied->manufacturer.isEmpty() && supplied->manufacturer != report.identity.manufacturer)
        return mismatch("The vendor-specific schema does not match the reported manufacturer.");
    if (!supplied->models.isEmpty() && !supplied->models.contains(report.identity.model))
        return mismatch("The settings schema does not support the reported router model.");
    if (!supplied->firmwareVersions.isEmpty() &&
        !supplied->firmwareVersions.contains(report.identity.firmware))
        return mismatch("The settings schema does not support the reported firmware version.");
    if ((!supplied->manufacturer.isEmpty() || !supplied->models.isEmpty() ||
         !supplied->firmwareVersions.isEmpty()) &&
        (!report.identity.evidence || report.identity.evidence->freshness() != Freshness::Fresh))
        return mismatch("A fresh router identity report is required for these vendor-specific settings.");
    if (!current.firmware.isEmpty() && current.firmware != report.identity.firmware)
        return mismatch("The router firmware changed after the draft was created.");
    // Validate the authoritative copy, so a draft cannot relax field bounds while retaining its schema ID.
    return validateRouterSettings(*supplied, values);
}
} // namespace netraxis
