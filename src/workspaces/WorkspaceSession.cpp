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
    emit selectionChanged();
}
} // namespace netraxis
