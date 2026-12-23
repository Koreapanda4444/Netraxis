#pragma once
#include "RouterAdapter.h"
#include "domain/RouterBinding.h"
namespace netraxis {
enum class RouterIdentityMatch { Unverified, SameDevice, Conflict, NetworkConfirmationRequired };
struct RouterIdentityDecision {
    RouterIdentityMatch match = RouterIdentityMatch::Unverified;
    bool savedCredentialsAllowed = false;
    QString reason;
};
RouterIdentityDecision matchRouterIdentity(const RouterIdentityBinding &binding, const RouterCall &call,
                                           const RouterIdentity &identity, const QByteArray &peerCertificate);
} // namespace netraxis
