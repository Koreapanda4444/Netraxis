#pragma once
#include "DeviceRegistry.h"
#include "DeviceReachability.h"
#include "WiFiOverview.h"
namespace netraxis {
class LanController final : public QObject {
    Q_OBJECT
  public:
    LanController(TaskManager &tasks, WorkspaceSession &session, QObject *parent = nullptr);
    ~LanController() override;
    void setRepository(CoreRepository *repository);
    void observe(const PlatformSnapshot &snapshot);
    void setPaused(bool paused);
    Result<QVector<LanScope>> scopes() const;
    Status authorize(const LanScope &scope, bool confirmed);
    void revoke();
    void refresh();
    void probe(const QUuid &deviceId, const IpAddress &address);
    CoreRepository *repository() const { return paused_ ? nullptr : repository_; }
    Result<WorkspaceContext> context() const { return session_.currentContext(); }
    const std::optional<LanCollection> &collection() const { return collection_; }
    const std::optional<PlatformSnapshot> &snapshot() const { return snapshot_; }
    const std::optional<DeviceEchoResult> &lastEcho() const { return echo_; }
    const QString &message() const { return message_; }
    bool authorized() const;
    Result<LanPermit> authorizedPermit() const;
  signals:
    void changed();
    void platformRefreshRequested();

  private:
    void selectionChanged();
    void reset(const QString &reason);
    bool matches(const WorkspaceContext &context) const;
    void collect(bool requested);
    Status saveSnapshot(const QString &event);
    TaskManager &tasks_;
    WorkspaceSession &session_;
    CoreRepository *repository_ = nullptr;
    bool paused_ = false;
    std::optional<WorkspaceContext> active_;
    std::optional<PlatformSnapshot> snapshot_;
    std::optional<LanPermit> permit_;
    std::optional<LanCollection> collection_;
    std::optional<DeviceEchoResult> echo_;
    LanRateLimiter limiter_;
    quint64 collectionTask_ = 0, echoTask_ = 0;
    QString message_ = "Choose a current workspace and authorize one observed LAN subnet.";
};
} // namespace netraxis
