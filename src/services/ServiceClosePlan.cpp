#include "ServiceClosePlan.h"
#include <QSet>
namespace netraxis {
Status ManagedResourceObservation::validate() const {
    if (deviceId.isNull() || nativeResourceId.isEmpty() || nativeResourceId.size() > 1024 ||
        targetIdentity.isEmpty() || targetIdentity.size() > 512 || !evidence.validate() ||
        evidence.subjectId != deviceId || evidence.freshness() != Freshness::Fresh ||
        (exists &&
         (actualDigest.size() != 64 || QByteArray::fromHex(actualDigest).toHex() != actualDigest)) ||
        (!exists && !actualDigest.isEmpty()))
        return Status::failure({ErrorCode::InvalidInput,
                                "Managed resource needs fresh identity-bound readback.", false,
                                "service_close"});
    return success();
}
PublicationDraft planServiceClose(const PublishedService &p, const WorkspaceContext &current,
                                  const QVector<ManagedResourceObservation> &observations) {
    PublicationDraft draft;
    draft.intent = p.intent;
    draft.intent.context = current;
    draft.service = p.service;
    if (p.state == PublicationState::Closed) {
        draft.blockers << "This publication is already closed.";
        return draft;
    }
    if (current.workspaceId != p.intent.context.workspaceId ||
        current.environmentSignature != p.intent.context.environmentSignature || !draft.intent.validate() ||
        !p.service.validate() || p.intent.serviceId != p.service.id || observations.size() > 512) {
        draft.blockers << "Reconnect the publication's original workspace and network before cleanup.";
        return draft;
    }
    QSet<QString> keys;
    for (const auto &o : observations) {
        auto key = o.deviceId.toString() + "/" + o.nativeResourceId;
        if (!o.validate() || keys.contains(key)) {
            draft.blockers << "Cleanup observations are stale, duplicated or malformed.";
            return draft;
        }
        keys << key;
    }
    for (auto it = p.receipts.crbegin(); it != p.receipts.crend(); ++it) {
        const auto &r = *it;
        if (r.removed)
            continue;
        if (!r.validate() || r.setting.ownerId != p.intent.id || r.setting.operation != "create") {
            draft.blockers << "A setting has no valid Netraxis creation receipt.";
            continue;
        }
        const ManagedResourceObservation *observed = nullptr;
        for (const auto &o : observations)
            if (o.deviceId == r.setting.deviceId && o.nativeResourceId == r.nativeResourceId)
                observed = &o;
        if (!observed || observed->targetIdentity != r.targetIdentity ||
            observed->evidence.kind != r.verification.kind) {
            draft.blockers << "A managed setting's device identity or current state is unavailable.";
            continue;
        }
        if (observed->exists && observed->actualDigest != r.desiredDigest) {
            draft.blockers
                << "A managed setting was changed outside the approved publication; it will be preserved.";
            continue;
        }
        auto step = r.setting;
        step.id = QUuid::createUuid();
        step.operation = "delete";
        step.description = "Remove owned setting: " + r.setting.description;
        step.desired.insert("nativeResourceId", r.nativeResourceId);
        step.desired.insert("expectedDigest", QString::fromLatin1(r.desiredDigest));
        step.desired.insert("targetIdentity", r.targetIdentity);
        step.desired.insert("adapterId", r.adapterId);
        step.desired.insert("receiptId", r.setting.id.toString());
        step.desired.insert("expectAbsent", !observed->exists);
        step.risks << "Cleanup changes only this verified owned resource. Unrelated or modified settings are "
                      "preserved.";
        draft.steps << step;
    }
    draft.warnings << "Owned settings are removed in reverse creation order, from outer mappings back to "
                      "host rules. A fresh readback is required before each removal.";
    if (draft.steps.isEmpty())
        draft.warnings << "No remaining managed settings require removal.";
    return draft;
}
} // namespace netraxis
