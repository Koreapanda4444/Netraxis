#include "RouterSessions.h"
namespace netraxis {
QString routerAuthStateName(RouterAuthState state) {
    switch (state) {
    case RouterAuthState::SignedOut:
        return "Signed out";
    case RouterAuthState::Authenticating:
        return "Authenticating";
    case RouterAuthState::Authenticated:
        return "Authenticated";
    case RouterAuthState::Expired:
        return "Session expired";
    case RouterAuthState::Rejected:
        return "Authentication rejected";
    case RouterAuthState::PermissionDenied:
        return "Permission denied";
    case RouterAuthState::Unavailable:
        return "Unavailable";
    case RouterAuthState::Cancelled:
        return "Cancelled";
    case RouterAuthState::NetworkChanged:
        return "Network changed";
    }
    return "Unavailable";
}
RouterSessions::RouterSessions(QObject *parent) : QObject(parent) {
    timer_.setInterval(1000);
    connect(&timer_, &QTimer::timeout, this, &RouterSessions::expire);
    timer_.start();
}
bool RouterSessions::matches(const Entry &entry, const RouterCall &call, quint64 attempt) const {
    return entry.view.attempt == attempt && entry.workspaceId == call.workspace.workspaceId &&
           entry.networkSignature == call.workspace.environmentSignature &&
           entry.networkGeneration == call.workspace.generation && entry.sessionEpoch == call.sessionEpoch &&
           entry.profileRevision == capabilityCacheKey(call).profileRevision;
}
Result<quint64> RouterSessions::begin(const RouterCall &call) {
    auto valid = validateRouterCall(call);
    if (!valid)
        return Result<quint64>::failure(valid.error());
    if (call.principal.isEmpty() || call.principal.size() > 256)
        return Result<quint64>::failure(
            {ErrorCode::InvalidInput, "An account name is required.", false, "router_session"});
    if (!entries_.contains(call.profile.id) && entries_.size() >= 256)
        return Result<quint64>::failure(
            {ErrorCode::Conflict, "The router session registry is full.", false, "router_session"});
    Entry entry;
    entry.view = {call.profile.id,
                  RouterAuthState::Authenticating,
                  call.principal,
                  "A single explicit authentication request is pending.",
                  {},
                  {},
                  nextAttempt_++};
    entry.workspaceId = call.workspace.workspaceId;
    entry.networkSignature = call.workspace.environmentSignature;
    entry.networkGeneration = call.workspace.generation;
    entry.sessionEpoch = call.sessionEpoch;
    entry.profileRevision = capabilityCacheKey(call).profileRevision;
    entries_.insert(call.profile.id, entry);
    emit changed(call.profile.id);
    return Result<quint64>::success(entry.view.attempt);
}
Status RouterSessions::accept(const RouterCall &call, quint64 attempt, RouterSession value) {
    auto found = entries_.find(call.profile.id);
    if (found == entries_.end() || !matches(found.value(), call, attempt) ||
        found->view.state != RouterAuthState::Authenticating)
        return Status::failure({ErrorCode::Conflict,
                                "The authentication result belongs to an older router or network context.",
                                false, "router_session"});
    const auto lifetime = QDateTime::currentDateTimeUtc().msecsTo(value.expiresAt);
    if (value.id.isNull() || value.routerId != call.profile.id || value.principal != call.principal ||
        !value.expiresAt.isValid() || lifetime <= 0 || lifetime > 86400000 ||
        (value.token && (value.token->bytes().empty() || value.token->bytes().size() > 65536)))
        return Status::failure({ErrorCode::CorruptData,
                                "The adapter did not return a valid authenticated session.", false,
                                "router_session"});
    value.environmentSignature = call.workspace.environmentSignature;
    value.epoch = call.sessionEpoch;
    found->session = std::make_shared<const RouterSession>(std::move(value));
    found->deadline = QDeadlineTimer(lifetime);
    found->view.state = RouterAuthState::Authenticated;
    found->view.expiresAt = found->session->expiresAt;
    found->view.reason =
        "The adapter established this session; management permissions are evaluated separately.";
    emit changed(call.profile.id);
    return success();
}
void RouterSessions::fail(const RouterCall &call, quint64 attempt, const Error &error) {
    auto found = entries_.find(call.profile.id);
    if (found == entries_.end() || !matches(found.value(), call, attempt))
        return;
    found->session.reset();
    found->view.expiresAt = {};
    found->view.state = error.code == ErrorCode::Authentication     ? RouterAuthState::Rejected
                        : error.code == ErrorCode::PermissionDenied ? RouterAuthState::PermissionDenied
                        : error.code == ErrorCode::Cancelled        ? RouterAuthState::Cancelled
                                                                    : RouterAuthState::Unavailable;
    found->view.reason = routerAuthStateName(found->view.state);
    emit changed(call.profile.id);
}
Result<std::shared_ptr<const RouterSession>> RouterSessions::session(const RouterCall &call) {
    auto found = entries_.find(call.profile.id);
    if (found != entries_.end() && found->session &&
        (found->deadline.hasExpired() || found->session->expiresAt <= QDateTime::currentDateTimeUtc())) {
        found->session.reset();
        found->view.state = RouterAuthState::Expired;
        found->view.reason = "The authenticated session expired.";
        found->view.attempt = nextAttempt_++;
        const auto router = call.profile.id;
        QMetaObject::invokeMethod(this, [this, router] { emit changed(router); }, Qt::QueuedConnection);
    }
    if (found == entries_.end() || !matches(found.value(), call, found->view.attempt) || !found->session ||
        found->view.state != RouterAuthState::Authenticated)
        return Result<std::shared_ptr<const RouterSession>>::failure(
            {ErrorCode::Authentication, "A current authenticated router session is required.", false,
             "router_auth_required"});
    return Result<std::shared_ptr<const RouterSession>>::success(found->session);
}
RouterSessionView RouterSessions::view(const QUuid &router) const {
    auto found = entries_.constFind(router);
    if (found != entries_.cend())
        return found->view;
    RouterSessionView view;
    view.routerId = router;
    return view;
}
void RouterSessions::signOut(const QUuid &router, const QString &reason) {
    auto found = entries_.find(router);
    if (found == entries_.end())
        return;
    found->session.reset();
    found->view.state = RouterAuthState::SignedOut;
    found->view.reason = reason;
    found->view.expiresAt = {};
    found->view.attempt = nextAttempt_++;
    emit changed(router);
}
void RouterSessions::invalidateNetwork(const QString &reason) {
    for (auto it = entries_.begin(); it != entries_.end(); ++it) {
        if (!it->session && it->view.state == RouterAuthState::NetworkChanged)
            continue;
        it->session.reset();
        it->view.state = RouterAuthState::NetworkChanged;
        it->view.reason = reason;
        it->view.expiresAt = {};
        it->view.attempt = nextAttempt_++;
        emit changed(it.key());
    }
}
void RouterSessions::synchronized(const QUuid &router, const QDateTime &at) {
    auto found = entries_.find(router);
    if (found == entries_.end() || !at.isValid() || found->view.state != RouterAuthState::Authenticated)
        return;
    found->view.lastSynchronizedAt = at;
    emit lastSynchronizedChanged(router, at);
}
void RouterSessions::expire() {
    for (auto it = entries_.begin(); it != entries_.end(); ++it)
        if (it->session &&
            (it->deadline.hasExpired() || it->session->expiresAt <= QDateTime::currentDateTimeUtc())) {
            it->session.reset();
            it->view.state = RouterAuthState::Expired;
            it->view.reason = "The authenticated session expired. Refresh or sign in again.";
            it->view.attempt = nextAttempt_++;
            emit changed(it.key());
        }
}
} // namespace netraxis
namespace netraxis {
Status RouterSessions::observe(const RouterCall &call, const RouterSessionObservation &observation) {
    auto valid = observation.validate();
    if (!valid)
        return valid;
    auto found = entries_.find(call.profile.id);
    if (found == entries_.end() || !found->session || !matches(found.value(), call, found->view.attempt) ||
        observation.routerId != call.profile.id || observation.sessionId != found->session->id)
        return Status::failure({ErrorCode::Conflict, "The session status belongs to an older router session.",
                                false, "router_session"});
    if (observation.state == RemoteSessionState::PermissionDenied) {
        found->view.reason = "The router denied this operation; the authenticated session remains separate "
                             "from feature permissions.";
        emit changed(call.profile.id);
        return success();
    }
    if (observation.state == RemoteSessionState::Active &&
        (!observation.expiresAt.isValid() || observation.expiresAt > QDateTime::currentDateTimeUtc())) {
        if (observation.expiresAt.isValid()) {
            auto session = std::make_shared<RouterSession>(*found->session);
            session->expiresAt = observation.expiresAt;
            found->session = session;
            found->view.expiresAt = session->expiresAt;
            found->deadline = QDeadlineTimer(QDateTime::currentDateTimeUtc().msecsTo(session->expiresAt));
        }
        found->view.reason = "The router explicitly confirmed this session.";
        emit changed(call.profile.id);
        return success();
    }
    found->session.reset();
    found->view.expiresAt = {};
    found->view.attempt = nextAttempt_++;
    found->view.state = observation.state == RemoteSessionState::Rejected    ? RouterAuthState::Rejected
                        : observation.state == RemoteSessionState::LoggedOut ? RouterAuthState::SignedOut
                                                                             : RouterAuthState::Expired;
    found->view.reason = routerAuthStateName(found->view.state);
    emit changed(call.profile.id);
    return success();
}
void RouterSessions::operationFailed(const RouterCall &call, const Error &error) {
    auto found = entries_.find(call.profile.id);
    if (found == entries_.end() || !matches(found.value(), call, found->view.attempt) || !found->session ||
        (call.session && call.session->id != found->session->id))
        return;
    if (error.code == ErrorCode::Authentication) {
        found->session.reset();
        found->view.expiresAt = {};
        found->view.attempt = nextAttempt_++;
        found->view.state = error.component == "router_session_expired" ? RouterAuthState::Expired
                                                                        : RouterAuthState::Rejected;
        found->view.reason = routerAuthStateName(found->view.state);
    } else if (error.code == ErrorCode::PermissionDenied)
        found->view.reason = "This operation requires a permission that the router session does not provide.";
    else
        found->view.reason = "The last operation could not be verified; session expiry remains unchanged.";
    emit changed(call.profile.id);
}
} // namespace netraxis

namespace netraxis {
Status RouterSessions::rebind(const RouterCall &before, const RouterCall &after) {
    auto it = entries_.find(before.profile.id);
    auto stripped = after;
    stripped.profile.credentialRef = before.profile.credentialRef;
    if (it == entries_.end() || !matches(it.value(), before, it->view.attempt) ||
        capabilityCacheKey(stripped).text() != capabilityCacheKey(before).text())
        return Status::failure({ErrorCode::Conflict,
                                "Only the vault reference may change for a live session.", false,
                                "router_session"});
    it->profileRevision = capabilityCacheKey(after).profileRevision;
    return success();
}
} // namespace netraxis
