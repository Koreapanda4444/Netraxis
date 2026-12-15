#include "WorkspaceSession.h"
namespace netraxis {
WorkspaceSession::WorkspaceSession(QObject *parent) : QObject(parent), tracker_(this) {
    connect(&tracker_, &NetworkTransitionTracker::environmentChanged, this, [this] { reload(); });
}
void WorkspaceSession::setRepository(CoreRepository *repository) {
    repository_ = repository;
    reload();
}
void WorkspaceSession::setPaused(bool paused) {
    paused_ = paused;
    reload();
}
void WorkspaceSession::reload() {
    if (!repository_ || paused_) {
        selection_ = {WorkspaceMatchKind::Unavailable,
                      {},
                      paused_ ? "Workspace storage is busy." : "Workspace storage is unavailable.",
                      {}};
        emit selectionChanged();
        return;
    }
    WorkspaceRegistry registry(*repository_);
    auto profiles = registry.profiles();
    if (!profiles) {
        selection_ = {WorkspaceMatchKind::Unavailable, {}, profiles.error().message, {}};
        emit selectionChanged();
        return;
    }
    selection_ = WorkspaceMatcher::match(tracker_.current(), profiles.value());
    bool manualValid = false;
    for (const auto &profile : profiles.value())
        if (profile.workspace.id == manualWorkspace_ && profile.workspace.enabled)
            manualValid = true;
    if (!manualWorkspace_.isNull() && manualGeneration_ == environment().generation &&
        environment().fresh() && manualValid) {
        selection_.kind = WorkspaceMatchKind::Manual;
        selection_.workspaceId = manualWorkspace_;
        selection_.reason = "The workspace was explicitly selected for this observed connection. This does "
                            "not approve network configuration changes.";
    } else {
        manualWorkspace_ = {};
        manualGeneration_ = 0;
    }
    emit selectionChanged();
}
Status WorkspaceSession::select(const QUuid &workspace, quint64 generation, bool confirmed) {
    if (!confirmed || !repository_ || paused_ || workspace.isNull() ||
        generation != environment().generation || !environment().fresh())
        return Status::failure(
            {ErrorCode::Conflict,
             "Selection requires explicit confirmation and the same fresh network environment.", false,
             "workspace_session"});
    auto records = repository_->workspaces();
    if (!records)
        return Status::failure(records.error());
    bool enabled = false;
    for (const auto &record : records.value())
        if (record.id == workspace && record.enabled)
            enabled = true;
    if (!enabled)
        return Status::failure({ErrorCode::Conflict, "This workspace is disabled or no longer exists.", false,
                                "workspace_session"});
    manualWorkspace_ = workspace;
    manualGeneration_ = generation;
    reload();
    return success();
}
Status WorkspaceSession::rememberCurrent(const QUuid &workspace, quint64 generation, bool confirmed) {
    if (!confirmed || !repository_ || paused_ || generation != environment().generation ||
        !environment().fresh() || environment().networks.isEmpty())
        return Status::failure({ErrorCode::Conflict,
                                "Remembering a network requires explicit confirmation and fresh observations "
                                "of the same connection.",
                                false, "workspace_session"});
    auto records = repository_->workspaces();
    if (!records)
        return Status::failure(records.error());
    bool enabled = false;
    for (const auto &record : records.value())
        if (record.id == workspace && record.enabled)
            enabled = true;
    if (!enabled)
        return Status::failure({ErrorCode::Conflict, "This workspace is disabled or no longer exists.", false,
                                "workspace_session"});
    const auto networks = environment().networks;
    auto saved = repository_->transaction([&]() -> Status {
        for (const auto &network : networks) {
            auto result = repository_->rememberNetwork(workspace, network);
            if (!result)
                return result;
        }
        return success();
    });
    if (saved)
        reload();
    return saved;
}
Result<WorkspaceContext> WorkspaceSession::currentContext() const {
    auto unavailable = []() {
        return Result<WorkspaceContext>::failure(
            {ErrorCode::Conflict,
             "There is no confirmed fresh workspace context. Refresh or choose a workspace.", false,
             "workspace_session"});
    };
    if (!repository_ || paused_ || !environment().fresh() || selection_.workspaceId.isNull() ||
        (selection_.kind != WorkspaceMatchKind::Recognized && selection_.kind != WorkspaceMatchKind::Manual))
        return unavailable();
    WorkspaceRegistry registry(*repository_);
    auto profiles = registry.profiles();
    if (!profiles)
        return Result<WorkspaceContext>::failure(profiles.error());
    bool exists = false;
    for (const auto &profile : profiles.value())
        if (profile.workspace.id == selection_.workspaceId && profile.workspace.enabled)
            exists = true;
    if (!exists)
        return unavailable();
    if (selection_.kind == WorkspaceMatchKind::Recognized) {
        auto actual = WorkspaceMatcher::match(environment(), profiles.value());
        if (actual.kind != WorkspaceMatchKind::Recognized || actual.workspaceId != selection_.workspaceId)
            return unavailable();
    }
    return Result<WorkspaceContext>::success({selection_.workspaceId, environment().signature,
                                              environment().generation,
                                              selection_.kind == WorkspaceMatchKind::Manual});
}
} // namespace netraxis
