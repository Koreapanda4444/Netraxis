#include "ChangePreflight.h"
namespace netraxis {
bool sameChangeContext(const WorkspaceContext &a, const WorkspaceContext &b) {
    return a.workspaceId == b.workspaceId && a.environmentSignature == b.environmentSignature &&
           a.generation == b.generation;
}
bool PreflightReport::ready() const {
    if (planId.isNull() || planDigest.size() != 64 || !checkedAt.isValid() || !failures.isEmpty() ||
        steps.isEmpty())
        return false;
    for (const auto &s : steps)
        if (!s.ready)
            return false;
    return true;
}
StepPreflight inspectChangeStep(const PreparedChangeStep &step, IChangeBackend &backend,
                                const TaskContext &task) {
    StepPreflight result;
    result.stepId = step.setting.id;
    auto check = task.check();
    if (!check) {
        result.failures << check.error().message;
        return result;
    }
    auto inspected = backend.inspect(step, task);
    if (!inspected) {
        result.failures << inspected.error().message;
        return result;
    }
    const auto &i = inspected.value();
    if (!i.target.validate() || i.target.toJson() != step.target.toJson())
        result.failures << "Target identity, profile, firmware or authenticated session changed.";
    if (i.actual != step.before)
        result.failures << "Current resource state differs from the approved before state.";
    if (!i.rightsGranted)
        result.failures << "Required host privileges or router administrator rights are unavailable.";
    if (!i.connected)
        result.failures << "The target connection or authenticated session is not current.";
    if (!i.capabilityVerified)
        result.failures << "The exact write capability and schema are unverified.";
    if (!i.conflictFree)
        result.failures << "Address, port or configuration conflict checks are incomplete or failed.";
    if (!i.ownershipMatched)
        result.failures << "Exclusive ownership of the affected resource is unverified.";
    if (i.evidence.isEmpty() || i.evidence.size() > 16)
        result.failures << "No bounded fresh readback evidence.";
    for (const auto &e : i.evidence)
        if (!e.validate() || e.subjectId != step.target.deviceId || e.freshness() != Freshness::Fresh ||
            e.kind !=
                (step.target.adapterId == "native" ? EvidenceKind::Observed : EvidenceKind::DeviceReported))
            result.failures << "Readback evidence is stale or belongs to another target.";
    result.evidence = i.evidence;
    result.warnings = i.limitations;
    result.ready = result.failures.isEmpty();
    return result;
}
PreflightReport runChangePreflight(const NetworkChangePlan &plan, IChangeBackend &backend,
                                   const TaskContext &task) {
    PreflightReport report;
    report.planId = plan.id();
    report.planDigest = plan.digest();
    report.context = plan.context();
    auto valid = plan.validate();
    if (!valid) {
        report.failures << valid.error().message;
        report.checkedAt = QDateTime::currentDateTimeUtc();
        return report;
    }
    for (const auto &step : plan.steps()) {
        auto current = backend.currentContext();
        if (!current || !sameChangeContext(current.value(), plan.context())) {
            report.failures << "The workspace or network changed during preflight.";
            break;
        }
        report.steps << inspectChangeStep(step, backend, task);
    }
    if (report.steps.size() != plan.steps().size())
        report.failures << "Preflight did not cover every ordered step.";
    report.checkedAt = QDateTime::currentDateTimeUtc();
    return report;
}
} // namespace netraxis
