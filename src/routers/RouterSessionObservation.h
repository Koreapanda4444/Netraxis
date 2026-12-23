#pragma once
#include "domain/Evidence.h"
namespace netraxis {
enum class RemoteSessionState { Active, Expired, Rejected, LoggedOut, PermissionDenied };
struct RouterSessionObservation {
    QUuid routerId, sessionId;
    RemoteSessionState state = RemoteSessionState::Active;
    QDateTime expiresAt;
    Evidence evidence;
    Status validate() const;
};
} // namespace netraxis
