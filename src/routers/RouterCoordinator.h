#pragma once
#include "CapabilityCache.h"
#include "RouterHealth.h"
#include "RouterProbe.h"
#include "RouterSessions.h"
#include "GatewayObservation.h"
#include "lan/LanController.h"
#include <QTimer>
namespace netraxis {
struct RouterDiagnosticCompletion {
    WorkspaceContext context;
    CapabilityCacheKey key;
    AdapterOperationResult operation;
};
class RouterCoordinator final : public QObject {
    Q_OBJECT
  public:
    RouterCoordinator(TaskManager &tasks, LanController &lan, QObject *parent = nullptr);
    ~RouterCoordinator() override;
    Result<QVector<RouterProfile>> profiles() const;
    Result<RouterCall> callFor(const QUuid &router) const;
    std::optional<RouterProbeReport> report(const QUuid &router);
    std::optional<RouterHealth> health(const QUuid &router) const;
    Result<GatewayObservation> gateway(const QUuid &router) const;
    void diagnose(const QUuid &router, bool refresh = true);
    void cancel(const QUuid &router);
    Status selectAdapter(const QUuid &router, const QString &adapterId);
    Status loadTrustedAdapter(const QString &path);
    AdapterRegistry &registry() { return registry_; }
    void invalidate(const QUuid &router);
    TaskManager &tasks() { return tasks_; }
    RouterSessions &sessions() { return sessions_; }
    CoreRepository *repository() const { return lan_.repository(); }
    const QString &message() const { return message_; }
  signals:
    void changed();
    void reauthenticationRequested(QUuid router);
    void contextInvalidated();

  private:
    void synchronize();
    void cancelAll();
    bool matches(const WorkspaceContext &context) const;
    TaskManager &tasks_;
    LanController &lan_;
    AdapterRegistry registry_;
    CapabilityCache cache_;
    mutable RouterSessions sessions_;
    struct Pending {
        RouterCall call;
        CapabilityCacheKey key;
    };
    QMap<quint64, Pending> pending_;
    QMap<QUuid, RouterHealth> health_;
    QMap<QUuid, QString> firmware_;
    QMap<QUuid, quint64> epochs_;
    QSet<QUuid> fresh_;
    std::optional<WorkspaceContext> active_;
    LanRateLimiter limiter_;
    QTimer expiry_, reconnect_;
    QString message_ = "Select a linked router and authorize its LAN subnet before diagnosing it.";
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::RouterDiagnosticCompletion)
