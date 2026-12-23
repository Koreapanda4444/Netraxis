#include "RouterOperation.h"
namespace netraxis {
Status RouterOperationRecord::validate() const {
    auto digest = [](const QByteArray &value) {
        return value.size() == 64 && QByteArray::fromHex(value).toHex() == value;
    };
    if (id.isNull() || routerId.isNull() || workspaceId.isNull() || resource.isEmpty() ||
        resource.size() > 128 || resource.contains(QChar::Null) || !digest(targetDigest) ||
        !digest(desiredDigest) || int(state) < 0 || int(state) > int(RouterOperationState::Reverted) ||
        !createdAt.isValid() || !updatedAt.isValid() || updatedAt < createdAt)
        return Status::failure({ErrorCode::InvalidInput, "Invalid router operation identity or digest.",
                                false, "router_operation"});
    return success();
}
bool validRouterOperationTransition(RouterOperationState before, RouterOperationState after) {
    if (before == after)
        return true;
    if (before == RouterOperationState::Planned)
        return after == RouterOperationState::InFlight || after == RouterOperationState::Failed;
    if (before == RouterOperationState::InFlight)
        return after == RouterOperationState::Verified || after == RouterOperationState::Failed ||
               after == RouterOperationState::Uncertain || after == RouterOperationState::Reverted;
    if (before == RouterOperationState::Uncertain)
        return after == RouterOperationState::Verified || after == RouterOperationState::Reverted ||
               after == RouterOperationState::Failed;
    return false;
}
} // namespace netraxis
