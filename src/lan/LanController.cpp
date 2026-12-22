#include "LanController.h"
namespace netraxis {
LanController::LanController(TaskManager &tasks, WorkspaceSession &session, QObject *parent)
    : QObject(parent), tasks_(tasks), session_(session) {
    connect(&session_, &WorkspaceSession::selectionChanged, this, &LanController::selectionChanged);
    connect(&tasks_, &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        if (id == collectionTask_) {
            collectionTask_ = 0;
            if (!result)
                message_ = result.error().message;
            else {
                auto collected = result.value().value<LanCollection>();
                if (!matches(collected.context) || !repository_ || paused_ || !authorized())
                    return;
                auto merged = DeviceRegistry(*repository_).merge(collected, *active_);
                if (!merged)
                    message_ = merged.error().message;
                else {
                    collection_ = merged.value().collection;
                    auto persisted = saveSnapshot("collected");
                    message_ = QString("%1 observed devices; %2. %3")
                                   .arg(collection_->devices.size())
                                   .arg(verificationLabel(collection_->state.verification),
                                        (collection_->limitations + merged.value().issues).join(" "));
                    if (!persisted)
                        message_ += " " + persisted.error().message;
                }
            }
            emit changed();
        } else if (id == echoTask_) {
            echoTask_ = 0;
            if (!result)
                message_ = result.error().message;
            else {
                auto measured = result.value().value<DeviceEchoResult>();
                if (!matches(measured.context) || !authorized())
                    return;
                echo_ = measured;
                auto persisted =
                    repository_
                        ? repository_->append(DeviceEchoObservation{
                              measured.context.workspaceId, measured.deviceId,
                              measured.context.environmentSignature, measured.address, measured.sample})
                        : Status::failure(
                              {ErrorCode::Storage, "LAN storage is unavailable.", false, "lan_controller"});
                if (persisted && measured.sample.outcome == EchoOutcome::Responded && collection_) {
                    auto records = repository_->lanDevices(measured.context.workspaceId);
                    if (records)
                        for (const auto &record : records.value())
                            if (record.profile.id == measured.deviceId)
                                for (auto &device : collection_->devices)
                                    if (device.deviceId == measured.deviceId) {
                                        device = record.latest;
                                        collection_->capturedAt = measured.sample.measuredAt;
                                    }
                }
                message_ = measured.sample.detail + (persisted ? QString() : " " + persisted.error().message);
            }
            emit changed();
        }
    });
}
LanController::~LanController() { reset({}); }
void LanController::setRepository(CoreRepository *repository) {
    reset("LAN storage changed. Authorize a scope to collect observations.");
    repository_ = repository;
    selectionChanged();
}
bool LanController::matches(const WorkspaceContext &context) const {
    auto current = session_.currentContext();
    return !paused_ && current && current.value().workspaceId == context.workspaceId &&
           current.value().environmentSignature == context.environmentSignature &&
           current.value().generation == context.generation;
}
bool LanController::authorized() const {
    auto current = session_.currentContext();
    return !paused_ && permit_ && current && bool(permit_->check(current.value()));
}
Result<LanPermit> LanController::authorizedPermit() const {
    if (!authorized())
        return Result<LanPermit>::failure({ErrorCode::Conflict,
                                           "The LAN authorization expired or the connection changed.", false,
                                           "lan_controller"});
    return Result<LanPermit>::success(*permit_);
}
void LanController::reset(const QString &reason) {
    if (collectionTask_)
        tasks_.cancel(collectionTask_);
    if (echoTask_)
        tasks_.cancel(echoTask_);
    collectionTask_ = echoTask_ = 0;
    permit_.reset();
    collection_.reset();
    echo_.reset();
    message_ = reason;
}
void LanController::selectionChanged() {
    auto current = session_.currentContext();
    if (!current || !active_ || active_->workspaceId != current.value().workspaceId ||
        active_->environmentSignature != current.value().environmentSignature ||
        active_->generation != current.value().generation) {
        auto persisted = saveSnapshot("context_invalidated");
        reset(current ? "The network context changed. Authorize a LAN scope for this connection."
                      : session_.selection().reason);
        if (!persisted)
            message_ += " " + persisted.error().message;
        snapshot_.reset();
    }
    active_ = current ? std::optional(current.value()) : std::nullopt;
    emit changed();
}
void LanController::setPaused(bool paused) {
    paused_ = paused;
    if (paused)
        reset("LAN observation is paused while storage is busy.");
    selectionChanged();
}
void LanController::observe(const PlatformSnapshot &snapshot) {
    if (paused_)
        return;
    snapshot_ = snapshot;
    auto current = session_.currentContext();
    if (!current) {
        emit changed();
        return;
    }
    active_ = current.value();
    if (permit_ && !permit_->check(*active_))
        reset("The LAN authorization expired. Choose a scope again.");
    if (authorized())
        collect(false);
    emit changed();
}
Result<QVector<LanScope>> LanController::scopes() const {
    if (paused_ || !snapshot_)
        return Result<QVector<LanScope>>::failure(
            {ErrorCode::Conflict, "Fresh network observations are unavailable.", true, "lan_controller"});
    return LanAccess::scopes(*snapshot_, session_.environment());
}
Status LanController::authorize(const LanScope &scope, bool confirmed) {
    auto current = session_.currentContext();
    if (paused_ || !snapshot_ || !repository_ || !current)
        return Status::failure({ErrorCode::Conflict, "Select a fresh workspace with available storage first.",
                                false, "lan_controller"});
    auto allowed =
        LanAccess::authorize(scope, current.value(), session_.environment(), *snapshot_, confirmed);
    if (!allowed)
        return Status::failure(allowed.error());
    reset({});
    active_ = current.value();
    permit_ = allowed.value();
    collect(true);
    emit changed();
    return success();
}
void LanController::revoke() {
    auto persisted = saveSnapshot("stopped");
    reset("LAN observation stopped. Saved profiles and history remain available.");
    if (!persisted)
        message_ += " " + persisted.error().message;
    emit changed();
}
void LanController::refresh() {
    emit platformRefreshRequested();
    collect(true);
}
void LanController::collect(bool requested) {
    if (collectionTask_ || !repository_ || !authorized() || !snapshot_ || !active_)
        return;
    auto available = scopes();
    bool sameScope = false;
    if (available)
        for (const auto &scope : available.value())
            sameScope |= scope.key() == permit_->scope().key();
    if (!sameScope) {
        reset("The authorized subnet is no longer present on this connection.");
        return;
    }
    auto rate = limiter_.acquire("collect/" + active_->workspaceId.toString() + "/" +
                                     QString::fromLatin1(active_->environmentSignature) + "/" +
                                     permit_->scope().key(),
                                 permit_->scope().intervalSeconds);
    if (!rate) {
        if (requested) {
            message_ = rate.error().message;
            emit changed();
        }
        return;
    }
    const auto snapshot = *snapshot_;
    const auto permit = *permit_;
    const auto current = *active_;
    auto job = tasks_.submit(
        [snapshot, permit, current](const TaskContext &task) -> TaskResult {
            auto result = LanCollector::collect(snapshot, permit, current, task);
            return result ? TaskResult::success(QVariant::fromValue(result.value()))
                          : TaskResult::failure(result.error());
        },
        3000);
    if (job) {
        collectionTask_ = job.value();
        message_ = "Reading passive observations for the authorized subnet…";
    } else
        message_ = job.error().message;
}
void LanController::probe(const QUuid &deviceId, const IpAddress &address) {
    if (echoTask_ || !authorized() || !collection_ || !snapshot_ || !active_)
        return;
    auto device = std::find_if(collection_->devices.cbegin(), collection_->devices.cend(),
                               [&](const auto &item) { return item.deviceId == deviceId; });
    if (device == collection_->devices.cend()) {
        message_ = "Refresh the selected device observation first.";
        emit changed();
        return;
    }
    auto rate = limiter_.acquire("echo/global", 5);
    if (!rate) {
        message_ = rate.error().message;
        emit changed();
        return;
    }
    const auto value = *device;
    const auto permit = *permit_;
    const auto current = *active_;
    const auto snapshot = *snapshot_;
    auto job = tasks_.submit(
        [value, address, permit, current, snapshot](const TaskContext &task) -> TaskResult {
            auto measured = DeviceReachability::measure(value, address, permit, current, snapshot, task);
            return measured ? TaskResult::success(QVariant::fromValue(measured.value()))
                            : TaskResult::failure(measured.error());
        },
        2000);
    if (job) {
        echoTask_ = job.value();
        message_ = "Sending one echo to the selected device…";
    } else
        message_ = job.error().message;
    emit changed();
}
Status LanController::saveSnapshot(const QString &event) {
    if (!repository_ || paused_ || !collection_)
        return success();
    return repository_->append(
        LanWorkspaceSnapshot{collection_->context.workspaceId, collection_->scope.interfaceId,
                             collection_->context.environmentSignature, collection_->scope.key(), event,
                             collection_->capturedAt, QDateTime::currentDateTimeUtc(), collection_->devices});
}
} // namespace netraxis
