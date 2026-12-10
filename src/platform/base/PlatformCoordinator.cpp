#include "PlatformCoordinator.h"
#include "NativeSupport.h"
#include <QThread>
#include <chrono>
namespace netraxis {
namespace {
template <class T, class Read>
PlatformSection<T> collect(INetworkPlatform &platform, PlatformFeature feature, const TaskContext &context,
                           Read read) {
    PlatformSection<T> value;
    const auto capability=evaluateCapability(feature,platform.featureState(feature),currentPermissions());
    value.state = capability.state;
    if (!capability.canRead) {
        value.state.verification = Verification::Skipped;
        return value;
    }
    auto ready = context.check();
    if (!ready) {
        value.error = ready.error();
        value.state.verification = Verification::Failed;
        return value;
    }
    auto result = read();
    if (result) {
        value.observations = std::move(result.value());
        value.state.verification = Verification::Healthy;
        value.state.reason = "Collected from the local provider. " + value.state.reason;
        for (const auto &observation : *value.observations)
            if (observation.evidence.errorCode) {
                value.state.verification = Verification::Degraded;
                value.state.reason =
                    "Some native fields were unavailable or restricted. This inventory is partial.";
                break;
            }
    } else {
        value.error = result.error();
        value.state.verification = Verification::Failed;
        value.state.reason = result.error().message;
    }
    return value;
}
} // namespace
PlatformSnapshot readPlatformSnapshot(INetworkPlatform &platform, const TaskContext &context) {
    PlatformSnapshot snapshot;
    snapshot.startedAt = QDateTime::currentDateTimeUtc();
    snapshot.capabilities = inspectCapabilities(platform);
    auto read = [&]<class T>(PlatformFeature feature, auto callback) {
        auto bounded = context.bounded(2000);
        return collect<T>(platform, feature, bounded, [&] { return callback(bounded); });
    };
    snapshot.interfaces = read.template operator()<NetworkInterface>(
        PlatformFeature::Interfaces, [&](const auto &c) { return platform.interfaces(c); });
    snapshot.routes = read.template operator()<Route>(PlatformFeature::Routes,
                                                      [&](const auto &c) { return platform.routes(c); });
    snapshot.resolvers = read.template operator()<ResolverConfiguration>(
        PlatformFeature::Resolvers, [&](const auto &c) { return platform.resolvers(c); });
    snapshot.leases = read.template operator()<DhcpLease>(PlatformFeature::Dhcp,
                                                          [&](const auto &c) { return platform.leases(c); });
    snapshot.neighbors = read.template operator()<NeighborRecord>(
        PlatformFeature::Neighbors, [&](const auto &c) { return platform.neighbors(c); });
    snapshot.wifi = read.template operator()<WiFiObservation>(
        PlatformFeature::WiFi, [&](const auto &c) { return platform.wifi(c); });
    snapshot.traffic = read.template operator()<InterfaceCounters>(
        PlatformFeature::Traffic, [&](const auto &c) { return platform.traffic(c); });
    snapshot.proxy = read.template operator()<ProxyObservation>(PlatformFeature::Proxy, [&](const auto &c) {
        auto value = platform.proxy(c);
        return value ? Result<QVector<Observation<ProxyObservation>>>::success({value.value()})
                     : Result<QVector<Observation<ProxyObservation>>>::failure(value.error());
    });
    snapshot.firewall =
        read.template operator()<FirewallInventory>(PlatformFeature::Firewall, [&](const auto &c) {
            auto value = platform.firewall(c);
            return value ? Result<QVector<Observation<FirewallInventory>>>::success({value.value()})
                         : Result<QVector<Observation<FirewallInventory>>>::failure(value.error());
        });
    snapshot.ownership =
        read.template operator()<NetworkOwnership>(PlatformFeature::Interfaces, [&](const auto &c) {
            auto value = platform.ownership(c);
            if (!value)
                return Result<QVector<Observation<NetworkOwnership>>>::failure(value.error());
            QVector<Observation<NetworkOwnership>> result;
            for (const auto &item : value.value())
                result.push_back(nativeObservation(item, platform.descriptor(),
                                                   "ownership/" + item.nativeInterfaceId,
                                                   "Native.network.service.ownership"));
            return Result<QVector<Observation<NetworkOwnership>>>::success(result);
        });
    snapshot.routingRules = read.template operator()<RoutingRule>(
        PlatformFeature::Routes, [&](const auto &c) { return platform.routingRules(c); });
    snapshot.sockets = read.template operator()<SocketObservation>(
        PlatformFeature::Sockets, [&](const auto &c) { return platform.sockets(c); });
    snapshot.completedAt = QDateTime::currentDateTimeUtc();
    return snapshot;
}
PlatformCoordinator::PlatformCoordinator(TaskManager &tasks, std::shared_ptr<INetworkPlatform> platform,
                                         QObject *parent)
    : QObject(parent), tasks_(tasks), platform_(std::move(platform)),
      gate_(std::make_shared<std::timed_mutex>()) {
    qRegisterMetaType<PlatformSnapshot>();
    qRegisterMetaType<Error>();
    connect(&tasks_, &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        if (!operations_.remove(id) || stopped_)
            return;
        if (id == refresh_) {
            refresh_ = 0;
            emit refreshingChanged(false);
            if (!result)
                emit failed(result.error());
            else if (result.value().canConvert<PlatformSnapshot>())
                emit snapshotReady(result.value().value<PlatformSnapshot>());
            else
                emit failed(
                    {ErrorCode::Internal, "The provider returned an invalid snapshot.", false, "platform"});
        }
        emit operationFinished(id, result);
    });
}
PlatformCoordinator::~PlatformCoordinator() { stop(); }
Result<quint64> PlatformCoordinator::submit(Operation operation, int timeoutMs) {
    if (QThread::currentThread() != thread() || !operation || !platform_ || stopped_)
        return Result<quint64>::failure(
            {ErrorCode::Conflict, "The platform coordinator is unavailable.", false, "platform"});
    const auto platform = platform_;
    const auto gate = gate_;
    auto job = tasks_.submit(
        [platform, gate, operation = std::move(operation)](const TaskContext &context) -> TaskResult {
            std::unique_lock<std::timed_mutex> lock(*gate, std::defer_lock);
            while (!lock.try_lock_for(std::chrono::milliseconds(10))) {
                auto ready = context.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
            }
            auto ready = context.check();
            if (!ready)
                return TaskResult::failure(ready.error());
            return operation(*platform, context);
        },
        timeoutMs);
    if (job)
        operations_.insert(job.value());
    return job;
}
Result<quint64> PlatformCoordinator::refresh(int timeoutMs) {
    if (refresh_)
        return Result<quint64>::failure(
            {ErrorCode::Conflict, "A native refresh is already running.", true, "platform"});
    auto job = submit(
        [](INetworkPlatform &platform, const TaskContext &context) -> TaskResult {
            auto snapshot = readPlatformSnapshot(platform, context);
            auto ready = context.check();
            if (!ready)
                return TaskResult::failure(ready.error());
            return TaskResult::success(QVariant::fromValue(snapshot));
        },
        timeoutMs);
    if (job) {
        refresh_ = job.value();
        emit refreshingChanged(true);
    }
    return job;
}
void PlatformCoordinator::cancel(quint64 id) {
    if (operations_.contains(id))
        tasks_.cancel(id);
}
void PlatformCoordinator::cancelRefresh() {
    if (refresh_)
        tasks_.cancel(refresh_);
}
void PlatformCoordinator::stop() {
    if (stopped_)
        return;
    stopped_ = true;
    for (auto id : std::as_const(operations_))
        tasks_.cancel(id);
}
} // namespace netraxis
