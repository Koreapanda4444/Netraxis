#pragma once
#include "platform/base/PortableNetworkPlatform.h"
#include "platform/base/CounterTracker.h"
namespace netraxis {
class MacPlatform final : public PortableNetworkPlatform {
  public:
    using PortableNetworkPlatform::PortableNetworkPlatform;
    Result<QVector<Observation<NetworkInterface>>> interfaces(const TaskContext &context) override;
    Result<QVector<Observation<Route>>> routes(const TaskContext &context) override;
    Result<QVector<NetworkOwnership>> ownership(const TaskContext &context) override;
    Result<QVector<Observation<ResolverConfiguration>>> resolvers(const TaskContext &context) override;
    Result<Observation<ProxyObservation>> proxy(const TaskContext &context) override;
    Result<QVector<Observation<SocketObservation>>> sockets(const TaskContext &context) override;
    Result<QVector<Observation<InterfaceCounters>>> traffic(const TaskContext &context) override;
    Result<QVector<Observation<WiFiObservation>>> wifi(const TaskContext &context) override;
    Result<PlatformChangeValue> configuration(PlatformFeature feature, const QString &nativeId,
                                              const TaskContext &context) override;
    Status apply(const PlatformChange &change, const PrivilegePermit &permit,
                 const TaskContext &context) override;
    Result<QVector<Observation<NeighborRecord>>> neighbors(const TaskContext &context) override;
    FeatureState featureState(PlatformFeature feature) const override;

  private:
    CounterTracker counters_;
};
} // namespace netraxis
