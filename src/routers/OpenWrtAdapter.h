#pragma once
#include "OpenWrtData.h"
#include "OpenWrtChanges.h"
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

    Result<OpenWrtChangePlan> preview(const RouterCall &, const QString &schemaId, const QJsonObject &,
                                      const TaskContext &);
    Result<QJsonObject> write(const RouterCall &, const RouterWriteRequest &, const TaskContext &) override;

    Result<QJsonObject> managedSectionState(const RouterCall &, const QString &config, const QString &section,
                                            const TaskContext &);
    Status restoreManagedOwnership(const RouterCall &, const QString &config, const QString &section,
                                   const QString &deviceIdentity, const QByteArray &expectedStateDigest,
                                   const TaskContext &);
    Result<QByteArray> configurationDigest(const RouterCall &, const QString &config, const TaskContext &);

  private:
    Result<QMap<QString, QJsonObject>> mutationConfigs(const RouterCall &, const TaskContext &);
    QMap<QUuid, OpenWrtChangePlan> plans_;
    QMap<QString, QByteArray> ownedSections_;
    QString ownershipKey(const RouterCall &, const QString &, const QString &) const;
    Result<QJsonObject> config(const RouterCall &, const QString &, const TaskContext &);
    OpenWrtRpc rpc_;
};
} // namespace netraxis
