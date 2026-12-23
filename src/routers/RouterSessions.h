#pragma once
#include "RouterAdapter.h"
#include "CapabilityCache.h"
#include "RouterSessionObservation.h"
#include <QTimer>
namespace netraxis {
enum class RouterAuthState {
    SignedOut,
    Authenticating,
    Authenticated,
    Expired,
    Rejected,
    PermissionDenied,
    Unavailable,
    Cancelled,
    NetworkChanged
};
struct RouterSessionView {
    QUuid routerId;
    RouterAuthState state = RouterAuthState::SignedOut;
    QString principal, reason;
    QDateTime expiresAt, lastSynchronizedAt;
    quint64 attempt = 0;
};
QString routerAuthStateName(RouterAuthState state);
class RouterSessions final : public QObject {
    Q_OBJECT
  public:
    explicit RouterSessions(QObject *parent = nullptr);
    Result<quint64> begin(const RouterCall &call);
    Status accept(const RouterCall &call, quint64 attempt, RouterSession session);
    void fail(const RouterCall &call, quint64 attempt, const Error &error);
    Result<std::shared_ptr<const RouterSession>> session(const RouterCall &call);
    RouterSessionView view(const QUuid &router) const;
    void signOut(const QUuid &router, const QString &reason = "The session was signed out.");
    void invalidateNetwork(const QString &reason);
    void synchronized(const QUuid &router, const QDateTime &at);
    void expire();
    Status rebind(const RouterCall &before, const RouterCall &after);
    Status observe(const RouterCall &call, const RouterSessionObservation &observation);
    void operationFailed(const RouterCall &call, const Error &error);
  signals:
    void changed(QUuid router);
    void lastSynchronizedChanged(QUuid router, QDateTime at);

  private:
    struct Entry {
        RouterSessionView view;
        QByteArray networkSignature, profileRevision;
        QUuid workspaceId;
        quint64 networkGeneration = 0, sessionEpoch = 0;
        QDeadlineTimer deadline;
        std::shared_ptr<const RouterSession> session;
    };
    bool matches(const Entry &entry, const RouterCall &call, quint64 attempt) const;
    QMap<QUuid, Entry> entries_;
    quint64 nextAttempt_ = 1;
    QTimer timer_;
};
} // namespace netraxis
