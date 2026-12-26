#pragma once
#include "ChangeVerification.h"
#include "ChangeExecutor.h"
#include "services/PublicationPlanner.h"
#include "routers/AdapterRegistry.h"
#include "routers/OpenWrtAdapter.h"
namespace netraxis {
struct ChangeRouterEndpoint {
    RouterCall call;
    RouterAdapterHandle handle;
};
class NativeChangeBackend final : public IChangeExecutionBackend {
  public:
    NativeChangeBackend(std::shared_ptr<INetworkPlatform>, WorkspaceContext,
                        std::shared_ptr<std::atomic_bool>, QMap<QUuid, ChangeRouterEndpoint>);
    void publication(const ServicePublishIntent &intent) {
        intent_ = intent;
        publishing_ = true;
    }
    Result<WorkspaceContext> currentContext() const override;
    Result<PlatformSnapshot> snapshot(const TaskContext &);
    Result<PublicationInputs> publicationInputs(const QVector<RouterProfile> &,
                                                const std::optional<PublicIpObservation> &,
                                                const TaskContext &);
    Result<QVector<ManagedResourceObservation>> managedResources(const PublishedService &,
                                                                 const TaskContext &);
    Result<PreparedChangeStep> prepare(const PlannedSetting &, const TaskContext &) override;
    Result<StepInspection> inspect(const PreparedChangeStep &, const TaskContext &) override;
    Status apply(const PreparedChangeStep &, const TaskContext &) override;

  private:
    Result<PlatformSnapshot> network(const TaskContext &);
    Status listener(const PlatformSnapshot &, const TaskContext &);
    Result<StepInspection> nativeInspection(const PreparedChangeStep &, const TaskContext &);
    Result<StepInspection> routerInspection(const PreparedChangeStep &, const TaskContext &);
    std::shared_ptr<INetworkPlatform> platform_;
    WorkspaceContext context_;
    std::shared_ptr<std::atomic_bool> alive_;
    QMap<QUuid, ChangeRouterEndpoint> routers_;
    std::optional<ServicePublishIntent> intent_;
    bool publishing_ = false;
};
QJsonObject nativeFirewallState(const FirewallSettings &);
} // namespace netraxis
