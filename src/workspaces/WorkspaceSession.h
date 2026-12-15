#pragma once
#include "WorkspaceMatcher.h"
namespace netraxis {
struct WorkspaceContext {
    QUuid workspaceId;
    QByteArray environmentSignature;
    quint64 generation = 0;
    bool manual = false;
};
class WorkspaceSession final : public QObject {
    Q_OBJECT
  public:
    explicit WorkspaceSession(QObject *parent = nullptr);
    void setRepository(CoreRepository *repository);
    void observe(const PlatformSnapshot &snapshot) { tracker_.observe(snapshot); }
    void invalidate(const QString &reason) { tracker_.invalidate(reason); }
    void reload();
    Status select(const QUuid &workspace, quint64 generation, bool confirmed);
    Status rememberCurrent(const QUuid &workspace, quint64 generation, bool confirmed);
    Result<WorkspaceContext> currentContext() const;
    void setPaused(bool paused);
    QString persistenceError() const { return persistenceError_; }
    const WorkspaceMatch &selection() const { return selection_; }
    const NetworkEnvironment &environment() const { return tracker_.current(); }
  signals:
    void selectionChanged();

  private:
    void recordSelection();
    std::optional<WorkspaceContext> recordedContext_;
    QVector<NetworkFingerprint> recordedNetworks_;
    QString persistenceError_;
    CoreRepository *repository_ = nullptr;
    NetworkTransitionTracker tracker_;
    WorkspaceMatch selection_;
    bool paused_ = false;
    QUuid manualWorkspace_;
    quint64 manualGeneration_ = 0;
};
} // namespace netraxis
