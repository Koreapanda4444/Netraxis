#include "RouterCoordinator.h"
#include <QElapsedTimer>
#include <algorithm>
namespace netraxis {
RouterCoordinator::RouterCoordinator(TaskManager &tasks, LanController &lan, QObject *parent)
    : QObject(parent), tasks_(tasks), lan_(lan), sessions_(this) {
    const auto issues = registry_.discoverBundled();
    if (!issues.isEmpty())
        message_ = "Some installed adapters could not be loaded: " + issues.join(" ");
    connect(&lan_, &LanController::changed, this, &RouterCoordinator::synchronize);
    connect(&tasks_, &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        auto found = pending_.find(id);
        if (found == pending_.end())
            return;
        const auto pending = found.value();
        pending_.erase(found);
        if (!matches(pending.call.workspace))
            return;
        auto current = callFor(pending.call.profile.id);
        if (!current || capabilityCacheKey(current.value()).text() != pending.key.text())
            return;
        if (!result) {
            sessions_.operationFailed(pending.call, result.error());
            auto outcome = describeAdapterFailure(pending.call.profile, AdapterOperation::Probe,
                                                  result.error(), QDateTime::currentDateTimeUtc(), 0);
            health_.insert(pending.call.profile.id, routerHealth(outcome));
            message_ = outcome.message;
            emit changed();
            return;
        }
        const auto completion = result.value().value<RouterDiagnosticCompletion>();
        if (!matches(completion.context) || completion.key.text() != pending.key.text() ||
            !completion.operation.validate())
            return;
        if (completion.operation.failure == AdapterFailure::AuthenticationRequired ||
            completion.operation.failure == AdapterFailure::PermissionDenied)
            sessions_.operationFailed(
                pending.call, {completion.operation.failure == AdapterFailure::AuthenticationRequired
                                   ? ErrorCode::Authentication
                                   : ErrorCode::PermissionDenied,
                               completion.operation.message, false, completion.operation.diagnosticCode});
        health_.insert(completion.operation.routerId, routerHealth(completion.operation));
        message_ = completion.operation.message;
        if (completion.operation.report) {
            auto key = completion.key;
            key.firmware = completion.operation.report->identity.firmware;
            firmware_.insert(key.routerId, key.firmware);
            const auto &report = *completion.operation.report;
            if (std::any_of(report.capabilities.begin(), report.capabilities.end(), [](const auto &feature) {
                    return feature.kind != RouterCapabilityKind::Connectivity && feature.canRead;
                }))
                if (auto *repository = lan_.repository()) {
                    auto preferences = repository->routerPreferences(key.routerId);
                    if (preferences) {
                        preferences.value().lastSynchronizedAt = report.checkedAt;
                        repository->saveRouterPreferences(preferences.value());
                    }
                }
            auto cached = cache_.put(key, *completion.operation.report);
            if (cached)
                fresh_.insert(key.routerId);
            else
                message_ += " Capability evidence could not be cached.";
        }
        emit changed();
    });
    connect(&sessions_, &RouterSessions::changed, this, [this](QUuid router) {
        cache_.invalidateRouter(router);
        fresh_.remove(router);
        const auto state = sessions_.view(router).state;
        if (state == RouterAuthState::Expired || state == RouterAuthState::Rejected ||
            state == RouterAuthState::SignedOut || state == RouterAuthState::NetworkChanged) {
            epochs_[router]++;
            for (auto it = pending_.begin(); it != pending_.end();) {
                if (it->call.profile.id == router) {
                    tasks_.cancel(it.key());
                    it = pending_.erase(it);
                } else
                    ++it;
            }
        }
        emit changed();
    });
    connect(&sessions_, &RouterSessions::lastSynchronizedChanged, this, [this](QUuid router, QDateTime at) {
        if (auto *repository = lan_.repository()) {
            auto preferences = repository->routerPreferences(router);
            if (preferences) {
                preferences.value().lastSynchronizedAt = at;
                repository->saveRouterPreferences(preferences.value());
            }
        }
        emit changed();
    });
    reconnect_.setInterval(5000);
    connect(&reconnect_, &QTimer::timeout, this, [this] {
        if (!lan_.authorized() || !pending_.isEmpty())
            return;
        auto available = profiles();
        if (!available)
            return;
        for (const auto &profile : available.value()) {
            auto preferences = lan_.repository()->routerPreferences(profile.id);
            if (!preferences || !preferences.value().enabled || !preferences.value().autoReconnect)
                continue;
            const auto state = sessions_.view(profile.id).state;
            if (report(profile.id) && state != RouterAuthState::Expired)
                continue;
            auto rate = limiter_.acquire("reconnect/" + profile.id.toString(), 30);
            if (!rate)
                continue;
            if (state == RouterAuthState::Expired && preferences.value().autoReauthenticate)
                emit reauthenticationRequested(profile.id);
            else
                diagnose(profile.id, false);
            break;
        }
    });
    reconnect_.start();
    expiry_.setInterval(1000);
    connect(&expiry_, &QTimer::timeout, this, [this] {
        bool expired = false;
        const auto ids = fresh_;
        for (const auto &id : ids)
            if (!report(id)) {
                fresh_.remove(id);
                expired = true;
            }
        if (expired) {
            message_ = "Capability evidence expired. Refresh the selected router.";
            emit changed();
        }
    });
    expiry_.start();
    synchronize();
}
RouterCoordinator::~RouterCoordinator() { cancelAll(); }
void RouterCoordinator::cancelAll() {
    for (auto it = pending_.cbegin(); it != pending_.cend(); ++it)
        tasks_.cancel(it.key());
    pending_.clear();
}
bool RouterCoordinator::matches(const WorkspaceContext &context) const {
    auto current = lan_.context();
    return lan_.authorized() && current && current.value().workspaceId == context.workspaceId &&
           current.value().environmentSignature == context.environmentSignature &&
           current.value().generation == context.generation;
}
void RouterCoordinator::synchronize() {
    auto context = lan_.context();
    if (!context || !lan_.authorized() || !active_ || !matches(*active_)) {
        cancelAll();
        sessions_.invalidateNetwork("The workspace, LAN authorization or network observation changed.");
        emit contextInvalidated();
        cache_.clear();
        health_.clear();
        firmware_.clear();
        fresh_.clear();
        active_ = context ? std::optional(context.value()) : std::nullopt;
        message_ = "Authorize the current router's subnet in Devices before running a diagnostic.";
        emit changed();
        return;
    }
    for (auto it = pending_.begin(); it != pending_.end();) {
        auto current = callFor(it->call.profile.id);
        if (!current || capabilityCacheKey(current.value()).text() != it->key.text()) {
            tasks_.cancel(it.key());
            it = pending_.erase(it);
        } else
            ++it;
    }
    emit changed();
}
Result<QVector<RouterProfile>> RouterCoordinator::profiles() const {
    auto context = lan_.context();
    auto *repository = lan_.repository();
    if (!repository)
        return Result<QVector<RouterProfile>>::failure(
            {ErrorCode::Conflict, "A current workspace with available storage is required.", false,
             "router_coordinator"});
    if (!context)
        return repository->registeredRouters();
    auto ids = repository->linkedRouters(context.value().workspaceId);
    if (!ids)
        return Result<QVector<RouterProfile>>::failure(ids.error());
    auto registered = repository->registeredRouters();
    if (!registered)
        return registered;
    QVector<RouterProfile> result;
    for (const auto &profile : registered.value())
        if (ids.value().contains(profile.id))
            result.push_back(profile);
    return Result<QVector<RouterProfile>>::success(result);
}
Result<RouterCall> RouterCoordinator::callFor(const QUuid &router) const {
    auto context = lan_.context();
    auto permit = lan_.authorizedPermit();
    if (!context || !permit)
        return Result<RouterCall>::failure({ErrorCode::Conflict,
                                            "A fresh workspace and explicit LAN authorization are required.",
                                            false, "router_coordinator"});
    auto available = profiles();
    if (!available)
        return Result<RouterCall>::failure(available.error());
    for (const auto &profile : available.value())
        if (profile.id == router) {
            RouterCall call{profile,
                            context.value(),
                            permit.value(),
                            context.value().workspaceId,
                            epochs_.value(router),
                            firmware_.value(router),
                            {},
                            {},
                            {},
                            {}};
            auto preferences = lan_.repository()->routerPreferences(router);
            auto policy = lan_.repository()->routerAccessPolicy(router);
            if (!preferences)
                return Result<RouterCall>::failure(preferences.error());
            if (!policy)
                return Result<RouterCall>::failure(policy.error());
            if (!preferences.value().enabled)
                return Result<RouterCall>::failure(
                    {ErrorCode::Conflict, "The router profile is disabled.", false, "router_coordinator"});
            call.principal = preferences.value().principal;
            call.access = std::make_shared<const RouterAccessPolicy>(policy.value());
            auto binding = lan_.repository()->routerBinding(router);
            if (!binding)
                return Result<RouterCall>::failure(binding.error());
            if (binding.value() && binding.value()->adapterId == profile.adapterId)
                call.approvedPeerCertificateSha256 = binding.value()->certificateSha256;
            auto session = sessions_.session(call);
            if (session)
                call.session = session.value();
            call.sessionEpoch = epochs_.value(router);
            auto valid = validateRouterCall(call);
            return valid ? Result<RouterCall>::success(call) : Result<RouterCall>::failure(valid.error());
        }
    return Result<RouterCall>::failure({ErrorCode::Conflict,
                                        "This router is not linked to the active workspace.", false,
                                        "router_coordinator"});
}
std::optional<RouterProbeReport> RouterCoordinator::report(const QUuid &router) {
    auto call = callFor(router);
    return call ? cache_.get(capabilityCacheKey(call.value())) : std::nullopt;
}
std::optional<RouterHealth> RouterCoordinator::health(const QUuid &router) const {
    auto found = health_.constFind(router);
    return found == health_.cend() ? std::nullopt : std::optional(found.value());
}
void RouterCoordinator::diagnose(const QUuid &router, bool refresh) {
    auto call = callFor(router);
    if (!call) {
        message_ = call.error().message;
        emit changed();
        return;
    }
    if (!refresh && report(router)) {
        message_ = "Showing fresh cached capabilities.";
        emit changed();
        return;
    }
    if (pending_.size() >= 2) {
        message_ = "Two router diagnostics are already running.";
        emit changed();
        return;
    }
    for (const auto &pending : pending_)
        if (pending.call.profile.id == router) {
            message_ = "This router diagnostic is already running.";
            emit changed();
            return;
        }
    auto rate = limiter_.acquire("router/diagnose", 5);
    if (!rate) {
        message_ = rate.error().message;
        emit changed();
        return;
    }
    auto handle = registry_.find(call.value().profile.adapterId);
    if (!handle) {
        message_ = handle.error().message;
        emit changed();
        return;
    }
    const auto captured = call.value();
    const auto key = capabilityCacheKey(captured);
    const auto provider = handle.value();
    cache_.invalidateRouter(router);
    fresh_.remove(router);
    auto job = tasks_.submit(
        [captured, key, provider](const TaskContext &task) -> TaskResult {
            QElapsedTimer elapsed;
            elapsed.start();
            const auto started = QDateTime::currentDateTimeUtc();
            auto probe = runRouterProbe(provider, captured, task);
            auto outcome = describeProbeResult(captured, probe, started, double(elapsed.elapsed()));
            return TaskResult::success(
                QVariant::fromValue(RouterDiagnosticCompletion{captured.workspace, key, outcome}));
        },
        captured.profile.adapterId == "openwrt" ? 15000 : 5000);
    if (job) {
        pending_.insert(job.value(), Pending{captured, key});
        message_ = "Checking the exact configured endpoint and adapter-reported features…";
    } else
        message_ = job.error().message;
    emit changed();
}
void RouterCoordinator::cancel(const QUuid &router) {
    for (auto it = pending_.begin(); it != pending_.end();) {
        if (it->call.profile.id == router) {
            tasks_.cancel(it.key());
            it = pending_.erase(it);
        } else
            ++it;
    }
    message_ = "Router diagnostic cancelled. Previous results are historical.";
    emit changed();
}
void RouterCoordinator::invalidate(const QUuid &router) {
    cancel(router);
    cache_.invalidateRouter(router);
    health_.remove(router);
    firmware_.remove(router);
    fresh_.remove(router);
    epochs_[router]++;
    sessions_.signOut(router, "The router profile or approved context changed.");
    emit changed();
}
Status RouterCoordinator::selectAdapter(const QUuid &router, const QString &adapterId) {
    auto installed = registry_.find(adapterId);
    if (!installed)
        return Status::failure(installed.error());
    auto available = profiles();
    if (!available)
        return Status::failure(available.error());
    for (auto profile : available.value())
        if (profile.id == router) {
            if (!installed.value().adapter->descriptor().protocols.contains(profile.endpoint.scheme()))
                return Status::failure({ErrorCode::Unsupported,
                                        "This adapter does not support the configured endpoint protocol.",
                                        false, "router_coordinator"});
            if (!profile.credentialRef.isEmpty() && profile.adapterId != adapterId)
                return Status::failure({ErrorCode::Conflict,
                                        "Forget the saved credential before changing this router's adapter.",
                                        false, "router_coordinator"});
            profile.adapterId = adapterId;
            auto saved = lan_.repository()->save(profile);
            if (saved)
                invalidate(router);
            return saved;
        }
    return Status::failure(
        {ErrorCode::Conflict, "The router profile is no longer available.", false, "router_coordinator"});
}
Status RouterCoordinator::loadTrustedAdapter(const QString &path) {
    auto result = registry_.loadTrustedFile(path, true);
    if (result)
        emit changed();
    return result;
}
} // namespace netraxis

namespace netraxis {
Result<GatewayObservation> RouterCoordinator::gateway(const QUuid &router) const {
    auto call = callFor(router);
    if (!call)
        return Result<GatewayObservation>::failure(call.error());
    if (!lan_.snapshot())
        return Result<GatewayObservation>::failure(
            {ErrorCode::Conflict, "A current native snapshot is required.", false, "gateway"});
    return observeGateway(*lan_.snapshot(), call.value());
}
} // namespace netraxis
