#include "RouterReauthentication.h"
#include <QJsonDocument>
namespace netraxis {
Status allowAutomaticReauthentication(const RouterCall &call, const RouterPreferences &preferences,
                                      const RouterIdentityBinding &binding, const RouterIdentity &identity,
                                      const QByteArray &certificate, RouterAuthState state) {
    auto invalid = [](const QString &reason) {
        return Status::failure({ErrorCode::Authentication, reason, false, "router_reauthentication"});
    };
    auto valid = validateRouterCall(call);
    if (!valid)
        return valid;
    valid = preferences.validate();
    if (!valid)
        return valid;
    if (preferences.routerId != call.profile.id || !preferences.enabled || !preferences.autoReconnect ||
        !preferences.autoReauthenticate || preferences.principal.isEmpty() ||
        preferences.principal != call.principal || QUuid(call.profile.credentialRef).isNull())
        return invalid("Automatic login is not enabled for this enrolled account.");
    if (state != RouterAuthState::Expired)
        return invalid("Automatic login is permitted only for a confirmed expired session, never for "
                       "rejected credentials or explicit logout.");
    if (call.profile.endpoint.scheme() != "https" || binding.certificateSha256.isEmpty() ||
        binding.certificateSha256 != certificate)
        return invalid(
            "Automatic login requires the previously approved, normally verified TLS certificate.");
    auto decision = matchRouterIdentity(binding, call, identity, certificate);
    if (decision.match != RouterIdentityMatch::SameDevice || !decision.savedCredentialsAllowed)
        return invalid(decision.reason);
    return success();
}
Status RouterLoginBudget::acquire(const QUuid &router, bool automatic) {
    if (router.isNull())
        return Status::failure({ErrorCode::InvalidInput, "A router is required for authentication.", false,
                                "router_login_budget"});
    if (!states_.contains(router) && states_.size() >= 256)
        return Status::failure(
            {ErrorCode::Conflict, "The login budget registry is full.", false, "router_login_budget"});
    auto &state = states_[router];
    const auto now = this->now();
    state.automaticAttempts.removeIf([&](qint64 at) { return now - at >= 600000; });
    if (now - state.lastAttempt < 5000 || now < state.blockedUntil ||
        (automatic && (state.rejected || state.automaticAttempts.size() >= 2)))
        return Status::failure({ErrorCode::Conflict,
                                "Authentication is cooling down or requires a manual retry. No additional "
                                "credentials were submitted.",
                                true, "router_login_budget"});
    state.lastAttempt = now;
    if (automatic)
        state.automaticAttempts.push_back(now);
    else
        state.rejected = false;
    return success();
}
void RouterLoginBudget::succeeded(const QUuid &router) {
    auto found = states_.find(router);
    if (found != states_.end()) {
        found->rejected = false;
        found->blockedUntil = 0;
    }
}
void RouterLoginBudget::failed(const QUuid &router, const Error &error) {
    auto found = states_.find(router);
    if (found == states_.end())
        return;
    if (error.component == "router_auth_rejected" || error.code == ErrorCode::Authentication) {
        found->rejected = true;
        found->blockedUntil = this->now() + 60000;
    } else
        found->blockedUntil = this->now() + 10000;
}
} // namespace netraxis

namespace netraxis {
QUuid RouterLoginBudget::accountKey(const RouterCall &call) {
    const auto material =
        QJsonDocument(QJsonObject{{"endpoint", call.profile.endpoint.toString(QUrl::FullyEncoded)},
                                  {"principal", call.principal},
                                  {"network", QString::fromLatin1(call.workspace.environmentSignature)}})
            .toJson(QJsonDocument::Compact);
    return QUuid::createUuidV5(QUuid("{f16c1508-513b-460e-a204-f8196adb4a21}"), material);
}
} // namespace netraxis
