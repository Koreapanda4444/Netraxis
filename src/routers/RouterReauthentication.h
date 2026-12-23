#pragma once
#include "RouterSessions.h"
#include "RouterIdentityMatch.h"
#include "domain/RouterPreferences.h"
#include <QElapsedTimer>
#include <functional>
namespace netraxis {
Status allowAutomaticReauthentication(const RouterCall &call, const RouterPreferences &preferences,
                                      const RouterIdentityBinding &binding, const RouterIdentity &identity,
                                      const QByteArray &certificate, RouterAuthState state);
class RouterLoginBudget final {
  public:
    explicit RouterLoginBudget(std::function<qint64()> now = {}) : now_(std::move(now)) { clock_.start(); }
    Status acquire(const QUuid &router, bool automatic);
    static QUuid accountKey(const RouterCall &call);
    void succeeded(const QUuid &router);
    void failed(const QUuid &router, const Error &error);

  private:
    struct State {
        QVector<qint64> automaticAttempts;
        qint64 lastAttempt = -1000000, blockedUntil = 0;
        bool rejected = false;
    };
    qint64 now() const { return now_ ? now_() : clock_.elapsed(); }
    std::function<qint64()> now_;
    QElapsedTimer clock_;
    QMap<QUuid, State> states_;
};
} // namespace netraxis
