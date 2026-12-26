#include "ChangeCompensation.h"
namespace netraxis {
namespace {
Error unsafe(const QString &s) { return {ErrorCode::Conflict, s, false, "compensation"}; }
} // namespace
Result<CompensationAction> proposeCompensation(const PreparedChangeStep &original,
                                               const ChangeStepExecution &execution,
                                               const StepInspection &live) {
    if (!original.validate() || execution.stepId != original.setting.id || !original.setting.reversible)
        return Result<CompensationAction>::failure(unsafe("This step has no safe compensation contract."));
    if (execution.state != ChangeStepState::Applied && execution.state != ChangeStepState::Verified &&
        execution.state != ChangeStepState::Uncertain &&
        execution.state != ChangeStepState::CompensationFailed)
        return Result<CompensationAction>::failure(
            unsafe("This step is not an applied or uncertain mutation."));
    if (!live.target.validate() || live.target.deviceId != original.target.deviceId ||
        live.target.identity != original.target.identity ||
        live.target.adapterId != original.target.adapterId ||
        live.target.profileRevision != original.target.profileRevision ||
        live.target.firmware != original.target.firmware || !live.connected || !live.rightsGranted ||
        !live.capabilityVerified || !live.conflictFree || !live.ownershipMatched || live.evidence.isEmpty() ||
        live.evidence.size() > 16)
        return Result<CompensationAction>::failure(
            unsafe("Fresh device identity, ownership, capability, connection and rights must be "
                   "re-established for recovery."));
    for (const auto &e : live.evidence)
        if (!e.validate() || e.subjectId != original.target.deviceId || e.freshness() != Freshness::Fresh ||
            e.kind != (original.target.adapterId == "native" ? EvidenceKind::Observed
                                                             : EvidenceKind::DeviceReported))
            return Result<CompensationAction>::failure(
                unsafe("Recovery readback has stale or mismatched provenance."));
    CompensationAction action;
    action.originalStepId = original.setting.id;
    action.currentTarget = live.target;
    if (live.actual == original.before) {
        action.alreadyRestored = true;
        action.limitations << "Fresh readback already matches the original state; no mutation is required.";
        return Result<CompensationAction>::success(action);
    }
    if (live.actual != original.after)
        return Result<CompensationAction>::failure(unsafe(
            "The current owned resource differs from both known states. Preserve it for manual review."));
    if (original.setting.operation != "create")
        return Result<CompensationAction>::failure(
            unsafe("Undoing a service closure could reopen exposure. Prepare a new publication with fresh "
                   "listener evidence and separate approval."));
    if (original.target.adapterId != "native" && original.target.adapterId != "openwrt")
        return Result<CompensationAction>::failure(
            unsafe("This adapter has no verified compensating-action contract."));
    PreparedChangeStep reverse = original;
    reverse.target = live.target;
    reverse.evidence = live.evidence;
    reverse.setting.id = QUuid::createUuidV5(original.setting.id, "compensation");
    reverse.setting.operation = "delete";
    reverse.setting.description = "Recover owned setting: " + original.setting.description;
    reverse.before = original.after;
    reverse.after = original.before;
    reverse.setting.desired.insert("nativeResourceId", original.nativeResourceId);
    reverse.setting.desired.insert("expectedDigest", QString::fromLatin1(publicationDigest(original.after)));
    reverse.setting.desired.insert("targetIdentity", original.target.identity);
    reverse.setting.desired.insert("adapterId", original.target.adapterId);
    reverse.setting.desired.insert("receiptId", original.setting.id.toString());
    reverse.setting.desired.insert("expectAbsent", false);
    reverse.setting.risks << "Recovery deletes only this unchanged application-created resource; "
                             "connectivity and permissions can still prevent it.";
    action.reverse = reverse;
    auto valid = reverse.validate();
    return valid ? Result<CompensationAction>::success(action)
                 : Result<CompensationAction>::failure(valid.error());
}
} // namespace netraxis
