#include "RouterAuthentication.h"
#include <chrono>
namespace netraxis {
namespace {
struct LoginResult {
    RouterSession session;
    RouterIdentity identity;
    QByteArray certificate;
    QUuid credential;
    CredentialFactory vault;
    bool retained = false;
    ~LoginResult() {
        if (!retained && !credential.isNull() && vault) {
            auto store = vault();
            if (store) {
                TaskContext cleanup(std::make_shared<std::atomic_bool>(false), QDeadlineTimer(2500));
                store.value()->remove(credential, cleanup);
            }
        }
    }
};
Error unavailable() {
    return {ErrorCode::Conflict, "The approved router context changed.", false, "router_auth"};
}
} // namespace
RouterAuthentication::RouterAuthentication(TaskManager &tasks, RouterCoordinator &coordinator,
                                           QObject *parent, std::shared_ptr<IRouterHttpClient> http,
                                           CredentialFactory vault)
    : QObject(parent), tasks_(tasks), coordinator_(coordinator),
      http_(http ? std::move(http) : std::make_shared<NativeRouterHttpClient>()),
      vault_(vault ? std::move(vault) : CredentialFactory(createCredentialStore)) {
    connect(&coordinator_, &RouterCoordinator::contextInvalidated, this, [this] {
        for (auto job : auxiliary_)
            tasks_.cancel(job);
        for (auto it = pending_.cbegin(); it != pending_.cend(); ++it)
            tasks_.cancel(it.key());
    });
    connect(&coordinator_, &RouterCoordinator::reauthenticationRequested, this,
            [this](QUuid id) { login(id, {}, false, true); });
    connect(&coordinator_.sessions(), &RouterSessions::changed, this, [this](QUuid id) {
        auto state = coordinator_.sessions().view(id).state;
        if (state == RouterAuthState::Rejected || state == RouterAuthState::SignedOut ||
            state == RouterAuthState::NetworkChanged)
            automaticReady_.remove(id);
    });
    connect(&tasks_, &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        auxiliary_.remove(id);
        auto *repository = coordinator_.repository();
        auto forgotten = forgetting_.find(id);
        if (forgotten != forgetting_.end()) {
            auto old = forgotten.value();
            forgetting_.erase(forgotten);
            if (!result || !repository) {
                message_ = "Saved credential could not be removed; its reference was retained.";
                emit changed();
                return;
            }
            auto profiles = repository->registeredRouters();
            if (profiles)
                for (auto profile : profiles.value())
                    if (profile.id == old.id && profile.credentialRef == old.credentialRef) {
                        profile.credentialRef.clear();
                        auto saved = repository->save(profile);
                        message_ = saved ? "Saved credential removed from the OS vault."
                                         : "The vault item was removed; profile cleanup needs retry.";
                        coordinator_.invalidate(profile.id);
                    }
            emit changed();
            return;
        }
        auto it = pending_.find(id);
        if (it == pending_.end())
            return;
        auto pending = it.value();
        pending_.erase(it);
        auto current = coordinator_.callFor(pending.call.profile.id);
        if (!current || capabilityCacheKey(current.value()).text() != capabilityCacheKey(pending.call).text())
            return;
        const auto account = RouterLoginBudget::accountKey(pending.call);
        if (!result) {
            budget_.failed(account, result.error());
            coordinator_.sessions().fail(pending.call, pending.attempt, result.error());
            message_ = "Login did not complete: " +
                       routerAuthStateName(coordinator_.sessions().view(pending.call.profile.id).state);
            emit changed();
            return;
        }
        const auto value = result.value().value<std::shared_ptr<LoginResult>>();
        if (!value || !repository)
            return;
        auto accepted = coordinator_.sessions().accept(pending.call, pending.attempt, value->session);
        if (!accepted)
            return;
        budget_.succeeded(account);
        automaticReady_.remove(pending.call.profile.id);
        auto finalCall = pending.call;
        if (!value->credential.isNull()) {
            finalCall.profile.credentialRef = value->credential.toString(QUuid::WithoutBraces);
            auto saved = repository->save(finalCall.profile);
            if (saved) {
                value->retained = true;
                coordinator_.sessions().rebind(pending.call, finalCall);
            } else
                finalCall = pending.call;
        }
        if (pending.savedEligible && (!value->credential.isNull() ? value->retained : true))
            automaticReady_.insert(finalCall.profile.id);
        RouterIdentityBinding binding{finalCall.profile.id,
                                      finalCall.profile.adapterId,
                                      value->identity.stableDeviceId,
                                      value->identity.manufacturer,
                                      value->identity.model,
                                      finalCall.workspace.environmentSignature,
                                      capabilityCacheKey(finalCall).profileRevision,
                                      value->certificate,
                                      QDateTime::currentDateTimeUtc()};
        auto bound = repository->saveRouterBinding(binding);
        message_ =
            "Authenticated. " + QString(value->retained ? "Credential saved in the OS vault. " : "") +
            (bound ? "The current connection identity was recorded."
                   : "Connection identity could not be recorded; automatic login remains unavailable.");
        coordinator_.sessions().synchronized(finalCall.profile.id, QDateTime::currentDateTimeUtc());
        emit changed();
    });
}
RouterAuthentication::~RouterAuthentication() {
    for (auto job : auxiliary_)
        tasks_.cancel(job);
    for (auto it = pending_.cbegin(); it != pending_.cend(); ++it)
        tasks_.cancel(it.key());
}
void RouterAuthentication::login(const QUuid &id, std::shared_ptr<SecretValue> password, bool save,
                                 bool automatic) {
    auto call = coordinator_.callFor(id);
    auto *repository = coordinator_.repository();
    if (!call || !repository) {
        message_ = call ? "Storage is unavailable." : call.error().message;
        emit changed();
        return;
    }
    for (const auto &profile : forgetting_)
        if (profile.id == id)
            return;
    for (const auto &pending : pending_)
        if (pending.call.profile.id == id)
            return;
    auto preferences = repository->routerPreferences(id);
    auto binding = repository->routerBinding(id);
    auto handle = coordinator_.registry().find(call.value().profile.adapterId);
    if (!preferences || !binding || !handle || call.value().principal.isEmpty() ||
        (save && !call.value().profile.credentialRef.isEmpty())) {
        message_ = "Choose an account and adapter. Forget an existing credential before replacing it.";
        emit changed();
        return;
    }
    if (auto contract = std::dynamic_pointer_cast<IRouterAuthenticationContract>(handle.value().adapter)) {
        auto supported = contract->authenticationSupport(call.value());
        if (!supported) {
            message_ = supported.error().message;
            emit changed();
            return;
        }
    }
    if (save && call.value().profile.endpoint.scheme() != "https") {
        message_ = "Saved password reuse requires an approved HTTPS identity. Explicit HTTP logins use a "
                   "password for this session only.";
        emit changed();
        return;
    }
    const auto previousState = coordinator_.sessions().view(id).state;
    if (automatic &&
        (!automaticReady_.contains(id) || previousState != RouterAuthState::Expired || !binding.value()))
        return;
    auto allowed = budget_.acquire(RouterLoginBudget::accountKey(call.value()), automatic);
    if (!allowed) {
        message_ = allowed.error().message;
        emit changed();
        return;
    }
    auto attempt = coordinator_.sessions().begin(call.value());
    if (!attempt)
        return;
    const bool savedEligible = !password || save;
    const auto captured = call.value();
    const auto provider = handle.value();
    auto job = tasks_.submit(
        [captured, provider, password, save, automatic, previousState, preferences = preferences.value(),
         binding = binding.value(), http = http_,
         factory = vault_](const TaskContext &task) mutable -> TaskResult {
            auto active = captured;
            RouterHttpRequest preflight;
            preflight.url = captured.profile.endpoint;
            preflight.maximumReplyBytes = 16384;
            preflight.allowTruncatedBody = true;
            auto peer = http->exchange(active, preflight, task);
            if (!peer)
                return TaskResult::failure(peer.error());
            active.approvedPeerCertificateSha256 = peer.value().peerCertificateSha256;
            RouterIdentity identity;
            identity.protocol = captured.profile.endpoint.scheme();
            // Saved passwords require a previously approved HTTPS peer on this exact network and profile.
            if (!password) {
                if (!binding ||
                    !matchRouterIdentity(*binding, captured, identity, peer.value().peerCertificateSha256)
                         .savedCredentialsAllowed)
                    return TaskResult::failure(unavailable());
                if (automatic) {
                    auto allowed =
                        allowAutomaticReauthentication(captured, preferences, *binding, identity,
                                                       peer.value().peerCertificateSha256, previousState);
                    if (!allowed)
                        return TaskResult::failure(allowed.error());
                }
                auto store = factory();
                if (!store)
                    return TaskResult::failure(store.error());
                auto secret = store.value()->read(QUuid(captured.profile.credentialRef), task);
                if (!secret)
                    return TaskResult::failure(secret.error());
                password = std::make_shared<SecretValue>(std::move(secret.value()));
            }
            std::unique_lock<std::timed_mutex> gate(*provider.gate, std::defer_lock);
            while (!gate.try_lock_for(std::chrono::milliseconds(25))) {
                auto ready = task.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
            }
            auto ready = task.check();
            if (!ready)
                return TaskResult::failure(ready.error());
            auto authenticated = provider.adapter->authenticate(active, *password, task);
            if (!authenticated)
                return TaskResult::failure(authenticated.error());
            auto value = std::make_shared<LoginResult>();
            value->session = authenticated.value();
            auto reported = provider.adapter->identity(
                RouterCall{active.profile, active.workspace, active.permit, active.linkedWorkspace,
                           active.sessionEpoch, active.firmware, active.principal,
                           std::make_shared<const RouterSession>(value->session), active.access,
                           active.approvedPeerCertificateSha256},
                task);
            if (reported && reported.value().validate(active.profile.id))
                value->identity = reported.value();
            value->certificate = peer.value().peerCertificateSha256;
            value->session.peerCertificateSha256 = value->certificate;
            if (binding && !binding->stableDeviceId.isEmpty() && !value->identity.stableDeviceId.isEmpty() &&
                binding->stableDeviceId != value->identity.stableDeviceId)
                return TaskResult::failure(unavailable());
            if (save) {
                auto store = factory();
                if (store) {
                    auto reference = store.value()->create(*password, task);
                    if (reference) {
                        value->credential = reference.value();
                        value->vault = factory;
                    }
                }
            }
            return TaskResult::success(QVariant::fromValue(value));
        },
        15000);
    if (job) {
        pending_.insert(job.value(), {captured, attempt.value(), savedEligible});
        message_ = "Authenticating with the selected router…";
    } else
        coordinator_.sessions().fail(captured, attempt.value(), job.error());
    emit changed();
}
void RouterAuthentication::cancel(const QUuid &id) {
    for (auto it = pending_.cbegin(); it != pending_.cend(); ++it)
        if (it->call.profile.id == id)
            tasks_.cancel(it.key());
}
void RouterAuthentication::logout(const QUuid &id) {
    auto call = coordinator_.callFor(id);
    cancel(id);
    coordinator_.sessions().signOut(id);
    message_ = "Signed out locally. An unreachable remote session expires on the router.";
    if (call && call.value().session) {
        auto handle = coordinator_.registry().find(call.value().profile.adapterId);
        if (handle) {
            auto job = tasks_.submit(
                [call = call.value(), provider = handle.value()](const TaskContext &task) -> TaskResult {
                    std::unique_lock<std::timed_mutex> gate(*provider.gate, std::defer_lock);
                    while (!gate.try_lock_for(std::chrono::milliseconds(25))) {
                        auto ready = task.check();
                        if (!ready)
                            return TaskResult::failure(ready.error());
                    }
                    auto result = provider.adapter->logout(call, *call.session, task);
                    return result ? TaskResult::success({}) : TaskResult::failure(result.error());
                },
                3000);
            if (job)
                auxiliary_.insert(job.value());
        }
    }
    emit changed();
}
void RouterAuthentication::forget(const QUuid &id) {
    auto *repository = coordinator_.repository();
    if (!repository)
        return;
    for (const auto &profile : forgetting_)
        if (profile.id == id)
            return;
    for (const auto &pending : pending_)
        if (pending.call.profile.id == id)
            return;
    auto profiles = repository->registeredRouters();
    if (!profiles)
        return;
    for (const auto &profile : profiles.value())
        if (profile.id == id) {
            for (const auto &other : profiles.value())
                if (other.id != id && !profile.credentialRef.isEmpty() &&
                    other.credentialRef == profile.credentialRef) {
                    message_ = "This vault reference is shared by another profile; resolve the duplicate "
                               "before removing it.";
                    emit changed();
                    return;
                }
            coordinator_.invalidate(id);
            if (profile.credentialRef.isEmpty()) {
                message_ = "No saved credential.";
                emit changed();
                return;
            }
            auto job = tasks_.submit(
                [reference = QUuid(profile.credentialRef),
                 factory = vault_](const TaskContext &task) -> TaskResult {
                    auto store = factory();
                    if (!store)
                        return TaskResult::failure(store.error());
                    auto removed = store.value()->remove(reference, task);
                    return removed ? TaskResult::success({}) : TaskResult::failure(removed.error());
                },
                5000);
            if (job) {
                forgetting_.insert(job.value(), profile);
            }
        }
}
} // namespace netraxis
