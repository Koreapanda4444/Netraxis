#include "NetworkTransitionTracker.h"
#include <QCryptographicHash>
namespace netraxis {
bool NetworkEnvironment::fresh(const QDateTime &now) const {
    return state == EnvironmentState::Ready && observedAt.isValid() && observedAt.msecsTo(now) >= 0 &&
           observedAt.msecsTo(now) < 10000;
}
NetworkTransitionTracker::NetworkTransitionTracker(QObject *parent) : QObject(parent) {
    qRegisterMetaType<NetworkEnvironment>();
    expiry_.setInterval(1000);
    connect(&expiry_, &QTimer::timeout, this, [this] {
        if (current_.state == EnvironmentState::Ready && !current_.fresh()) {
            invalidate("Network observations expired. Refresh before selecting a workspace.");
            current_.state = EnvironmentState::Stale;
            emit environmentChanged(current_);
        }
    });
    expiry_.start();
}
void NetworkTransitionTracker::invalidate(const QString &reason) {
    invalidatedAt_ = QDateTime::currentDateTimeUtc();
    ++current_.generation;
    current_.state = EnvironmentState::Transitioning;
    current_.networks.clear();
    current_.signature.clear();
    current_.reason = reason;
    emit environmentChanged(current_);
}
void NetworkTransitionTracker::observe(const PlatformSnapshot &snapshot) {
    if (!snapshot.startedAt.isValid() || !snapshot.completedAt.isValid() ||
        snapshot.completedAt < snapshot.startedAt ||
        (lastAttemptAt_.isValid() && snapshot.completedAt < lastAttemptAt_) ||
        (invalidatedAt_.isValid() && snapshot.startedAt < invalidatedAt_))
        return;
    lastAttemptAt_ = snapshot.completedAt;
    auto networks = NetworkFingerprintBuilder::build(snapshot);
    NetworkEnvironment next;
    next.generation = current_.generation;
    next.observedAt = snapshot.completedAt;
    if (!networks) {
        next.state = EnvironmentState::Unavailable;
        next.reason = networks.error().message;
    } else if (networks.value().isEmpty() &&
               (snapshot.interfaces.state.verification != Verification::Healthy ||
                snapshot.routes.state.verification != Verification::Healthy)) {
        next.state = EnvironmentState::Unavailable;
        next.reason =
            "Interface or default-route observations are partial; the connection state cannot be confirmed.";
    } else if (networks.value().isEmpty()) {
        next.state = EnvironmentState::Disconnected;
        next.reason = "No running physical interface with an observed default gateway was found.";
    } else {
        next.state = EnvironmentState::Ready;
        next.networks = networks.value();
        QStringList keys;
        for (const auto &network : next.networks)
            keys << network.nativeInterfaceId + "/" + QString::fromLatin1(network.digest());
        keys.sort();
        next.signature =
            QCryptographicHash::hash(keys.join('\n').toUtf8(), QCryptographicHash::Sha256).toHex();
        next.reason = "Fresh local network observations are available.";
    }
    if (next.signature != lastSignature_ || next.state != current_.state)
        ++next.generation;
    lastSignature_ = next.signature;
    current_ = next;
    emit environmentChanged(current_);
}
} // namespace netraxis
