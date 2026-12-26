#include "ChangeVerification.h"
namespace netraxis {
namespace {
Error mismatch(const QString &s) { return {ErrorCode::Conflict, s, false, "change_verification"}; }
} // namespace
ChangeVerification verifyChangeState(const PreparedChangeStep &step, const WorkspaceContext &context,
                                     IChangeBackend &backend, const TaskContext &task, bool restored) {
    ChangeVerification v;
    auto ready = task.check();
    if (!ready) {
        v.error = ready.error();
        return v;
    }
    auto current = backend.currentContext();
    if (!current || !sameChangeContext(current.value(), context)) {
        v.error = mismatch("Network context changed before readback.");
        return v;
    }
    auto read = backend.inspect(step, task);
    if (!read) {
        v.error = read.error();
        return v;
    }
    v.actual = read.value().actual;
    v.actualDigest = publicationDigest(v.actual);
    v.evidence = read.value().evidence;
    current = backend.currentContext();
    ready = task.check();
    if (!ready || !current || !sameChangeContext(current.value(), context)) {
        v.error = ready ? mismatch("Network context changed during readback.") : ready.error();
        return v;
    }
    if (!read.value().target.validate() || read.value().target.toJson() != step.target.toJson() ||
        v.actual != (restored ? step.before : step.after) || v.evidence.isEmpty() || v.evidence.size() > 16) {
        v.error = mismatch("Actual configuration or target identity does not match the expected state.");
        return v;
    }
    for (const auto &e : v.evidence)
        if (!e.validate() || e.subjectId != step.target.deviceId || e.freshness() != Freshness::Fresh ||
            e.kind !=
                (step.target.adapterId == "native" ? EvidenceKind::Observed : EvidenceKind::DeviceReported)) {
            v.error = mismatch("Readback lacks fresh identity-bound configuration evidence.");
            return v;
        }
    if (v.actual.value("exists") == true && !read.value().ownershipMatched) {
        v.error = mismatch("Readback could not establish ownership of the configured resource.");
        return v;
    }
    v.matched = true;
    return v;
}
Result<ManagedSettingReceipt> verifiedSettingReceipt(const PreparedChangeStep &step,
                                                     const ChangeVerification &v) {
    if (!step.validate() || step.setting.operation != "create" || !v.matched || v.actual != step.after ||
        v.actualDigest != publicationDigest(step.after) || v.evidence.isEmpty())
        return Result<ManagedSettingReceipt>::failure(
            mismatch("Only matching configuration readback can create an ownership receipt."));
    ManagedSettingReceipt r;
    r.setting = step.setting;
    r.nativeResourceId = step.nativeResourceId;
    r.adapterId = step.target.adapterId;
    r.targetIdentity = step.target.identity;
    r.desiredDigest = v.actualDigest;
    r.verification = v.evidence.first();
    auto valid = r.validate();
    return valid ? Result<ManagedSettingReceipt>::success(r)
                 : Result<ManagedSettingReceipt>::failure(valid.error());
}
} // namespace netraxis
