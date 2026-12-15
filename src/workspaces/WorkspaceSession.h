#pragma once
#include "WorkspaceMatcher.h"
namespace netraxis {
class WorkspaceSession final : public QObject {
    Q_OBJECT
  public:
    explicit WorkspaceSession(QObject *parent = nullptr);
    void setRepository(CoreRepository *repository);
    void observe(const PlatformSnapshot &snapshot) { tracker_.observe(snapshot); }
    void invalidate(const QString &reason) { tracker_.invalidate(reason); }
    void reload();
    void setPaused(bool paused);
    const WorkspaceMatch &selection() const { return selection_; }
    const NetworkEnvironment &environment() const { return tracker_.current(); }
  signals:
    void selectionChanged();

  private:
    CoreRepository *repository_ = nullptr;
    NetworkTransitionTracker tracker_;
    WorkspaceMatch selection_;
    bool paused_ = false;
};
} // namespace netraxis
