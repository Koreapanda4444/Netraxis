#pragma once
#include "core/Result.h"
#include <QDateTime>
#include <QUuid>
namespace netraxis {
enum class RouterOperationState { Planned, InFlight, Verified, Failed, Uncertain, Reverted };
struct RouterOperationRecord {
    QUuid id, routerId, workspaceId;
    QString resource;
    QByteArray targetDigest, desiredDigest;
    RouterOperationState state = RouterOperationState::Planned;
    QDateTime createdAt, updatedAt;
    Status validate() const;
};
bool validRouterOperationTransition(RouterOperationState before, RouterOperationState after);
} // namespace netraxis
