#pragma once
#include "workspaces/WorkspaceSession.h"
#include <QElapsedTimer>
#include <QHash>
namespace netraxis {
struct LanScope {
    QUuid interfaceId;
    QString nativeInterfaceId, interfaceName;
    std::optional<IpSubnet> subnet;
    int recordLimit = 512, intervalSeconds = 30;
    Status validate() const;
    QString key() const;
    bool contains(const IpAddress &address) const;
};
class LanPermit final {
  public:
    Status check(const WorkspaceContext &current) const;
    const LanScope &scope() const { return scope_; }
    const WorkspaceContext &context() const { return context_; }

  private:
    LanScope scope_;
    WorkspaceContext context_;
    QDeadlineTimer expires_;
    LanPermit(LanScope scope, WorkspaceContext context)
        : scope_(std::move(scope)), context_(std::move(context)), expires_(10 * 60 * 1000) {}
    friend class LanAccess;
};
class LanAccess final {
  public:
    static Result<QVector<LanScope>> scopes(const PlatformSnapshot &snapshot,
                                            const NetworkEnvironment &environment);
    static Result<LanPermit> authorize(const LanScope &scope, const WorkspaceContext &context,
                                       const NetworkEnvironment &environment,
                                       const PlatformSnapshot &snapshot, bool confirmed);
};
class LanRateLimiter final {
  public:
    LanRateLimiter() { clock_.start(); }
    Status acquire(const QString &key, int intervalSeconds);

  private:
    QElapsedTimer clock_;
    QHash<QString, qint64> previous_;
};
} // namespace netraxis
