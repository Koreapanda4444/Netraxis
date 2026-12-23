#pragma once
#include "RouterHttpClient.h"
#include <QJsonArray>
namespace netraxis {
using OpenWrtMethods = QMap<QString, QMap<QString, QJsonObject>>;
bool openWrtAllows(const RouterSession &, const QString &scope, const QString &object, const QString &method);
Result<QStringList> parseOpenWrtAcls(const QJsonObject &);
class OpenWrtRpc final {
  public:
    explicit OpenWrtRpc(std::shared_ptr<IRouterHttpClient> client = {});
    Result<QJsonObject> call(const RouterCall &, const QString &object, const QString &method,
                             const QJsonObject &, const TaskContext &, bool login = false);
    Result<OpenWrtMethods> methods(const RouterCall &, const TaskContext &);

  private:
    Result<QJsonValue> request(const RouterCall &, const QString &, const QJsonArray &, const TaskContext &,
                               bool login);
    std::shared_ptr<IRouterHttpClient> http_;
    quint32 nextId_ = 1;
};
} // namespace netraxis
