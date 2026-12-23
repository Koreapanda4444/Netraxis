#pragma once
#include "OpenWrtData.h"
namespace netraxis {
class OpenWrtAdapter final : public IRouterAdapter {
  public:
    explicit OpenWrtAdapter(std::shared_ptr<IRouterHttpClient> http = {}) : rpc_(std::move(http)) {}
    AdapterDescriptor descriptor() const override;
    Result<RouterSession> authenticate(const RouterCall &, const SecretValue &, const TaskContext &) override;
    Status logout(const RouterCall &, const RouterSession &, const TaskContext &) override;
    Result<RouterIdentity> identity(const RouterCall &, const TaskContext &) override;
    Result<QJsonObject> read(const RouterCall &, const QString &, const TaskContext &) override;
    Result<QVector<QJsonObject>> list(const RouterCall &, const QString &, const TaskContext &) override;
    Result<RouterProbeReport> probe(const RouterCall &, const TaskContext &) override;

  private:
    Result<QJsonObject> config(const RouterCall &, const QString &, const TaskContext &);
    OpenWrtRpc rpc_;
};
} // namespace netraxis
