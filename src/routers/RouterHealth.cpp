#include "RouterHealth.h"
namespace netraxis {
RouterHealth routerHealth(const AdapterOperationResult &operation) {
    RouterHealth health;
    health.checkedAt = operation.completedAt;
    health.lastOperation = operation;
    health.state = {Availability::ReadOnly, Verification::Healthy, operation.message};
    switch (operation.failure) {
    case AdapterFailure::None:
        break;
    case AdapterFailure::AuthenticationRequired:
        health.state.availability = Availability::RequiresAuth;
        health.state.verification = Verification::Degraded;
        break;
    case AdapterFailure::PermissionDenied:
        health.state.availability = Availability::RequiresElevation;
        health.state.verification = Verification::Degraded;
        break;
    case AdapterFailure::Unsupported:
        health.state = {Availability::Unsupported, Verification::Skipped, operation.message};
        break;
    case AdapterFailure::Cancelled:
        health.state.verification = Verification::Skipped;
        break;
    default:
        health.state.verification = Verification::Failed;
        break;
    }
    health.detail = operation.report ? operation.report->transportDetail : operation.message;
    if (operation.report && operation.failure == AdapterFailure::None) {
        bool managementVerified = false;
        for (const auto &capability : operation.report->capabilities)
            if (capability.kind != RouterCapabilityKind::Connectivity &&
                (capability.canRead || capability.canWrite))
                managementVerified = true;
        if (!managementVerified)
            health.detail += " Management features remain unverified.";
    }
    return health;
}
} // namespace netraxis
