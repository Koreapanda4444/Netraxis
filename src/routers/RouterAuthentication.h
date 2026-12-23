#pragma once
#include "RouterCoordinator.h"
#include "RouterHttpClient.h"
#include "RouterReauthentication.h"
namespace netraxis {
using CredentialFactory = std::function<Result<std::unique_ptr<ICredentialStore>>()>;
class RouterAuthentication final : public QObject {
    Q_OBJECT
  public:
    RouterAuthentication(TaskManager &, RouterCoordinator &, QObject *parent = nullptr,
                         std::shared_ptr<IRouterHttpClient> http = {}, CredentialFactory vault = {});
    ~RouterAuthentication() override;
    void login(const QUuid &, std::shared_ptr<SecretValue> password = {}, bool save = false,
               bool automatic = false);
    void logout(const QUuid &);
    void forget(const QUuid &);
    void cancel(const QUuid &);
    const QString &message() const { return message_; }
  signals:
    void changed();

  private:
    struct Pending {
        RouterCall call;
        quint64 attempt;

        bool savedEligible = false;
    };
    TaskManager &tasks_;
    RouterCoordinator &coordinator_;
    std::shared_ptr<IRouterHttpClient> http_;
    CredentialFactory vault_;
    RouterLoginBudget budget_;
    QMap<quint64, Pending> pending_;
    QMap<quint64, RouterProfile> forgetting_;
    QSet<QUuid> automaticReady_;
    QSet<quint64> auxiliary_;
    QString message_;
};
} // namespace netraxis
