#pragma once
#include "NetworkFingerprintBuilder.h"
#include <QTimer>
namespace netraxis {
enum class EnvironmentState { Unavailable, Transitioning, Disconnected, Ready, Stale };
struct NetworkEnvironment {
    quint64 generation = 0;
    EnvironmentState state = EnvironmentState::Unavailable;
    QDateTime observedAt;
    QByteArray signature;
    QVector<NetworkFingerprint> networks;
    QString reason;
    bool fresh(const QDateTime &now = QDateTime::currentDateTimeUtc()) const;
};
class NetworkTransitionTracker final : public QObject {
    Q_OBJECT
  public:
    explicit NetworkTransitionTracker(QObject *parent = nullptr);
    const NetworkEnvironment &current() const { return current_; }
    void observe(const PlatformSnapshot &snapshot);
    void invalidate(const QString &reason);
  signals:
    void environmentChanged(netraxis::NetworkEnvironment environment);

  private:
    NetworkEnvironment current_;
    QByteArray lastSignature_;
    QDateTime invalidatedAt_, lastAttemptAt_;
    QTimer expiry_;
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::NetworkEnvironment)
