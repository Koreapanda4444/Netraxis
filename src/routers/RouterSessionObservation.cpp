#include "RouterSessionObservation.h"
namespace netraxis {
Status RouterSessionObservation::validate() const {
    auto valid = evidence.validate();
    if (!valid)
        return valid;
    if (routerId.isNull() || sessionId.isNull() || int(state) < 0 ||
        int(state) > int(RemoteSessionState::PermissionDenied) || evidence.subjectId != routerId ||
        evidence.kind != EvidenceKind::DeviceReported || evidence.freshness() != Freshness::Fresh)
        return Status::failure({ErrorCode::InvalidInput,
                                "Session status requires fresh evidence from the selected router.", false,
                                "router_session"});
    if (expiresAt.isValid() && evidence.observedAt.msecsTo(expiresAt) > 86400000)
        return Status::failure({ErrorCode::InvalidInput,
                                "The reported session lifetime exceeds the supported limit.", false,
                                "router_session"});
    return success();
}
} // namespace netraxis
