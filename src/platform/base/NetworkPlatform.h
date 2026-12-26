#pragma once
#include "core/TaskManager.h"
#include "domain/ConfigurationModels.h"
#include "domain/Evidence.h"
#include "domain/PlatformObservations.h"
#include <variant>
namespace netraxis {
enum class BackendKind { Windows, Linux, MacOS, Unknown };
enum class PlatformFeature {
    Interfaces,
    Addresses,
    Routes,
    Resolvers,
    Events,
    AddressWrite,
    RouteWrite,
    ResolverWrite,
    Dhcp,
    Neighbors,
    WiFi,
    Sockets,
    Processes,
    Firewall,
    FirewallWrite,
    Traffic,
    Proxy,
    Secrets,
    Vpn
};
struct PlatformDescriptor {
    BackendKind kind = BackendKind::Unknown;
    QString name, implementation, hostIdentity;
};
struct AddressConfiguration {
    QString interfaceNativeId;
    QVector<InterfaceAddress> addresses;
};
struct RouteConfiguration {
    QString interfaceNativeId;
    QVector<Route> routes;
};
struct ResolverSettings {
    QString interfaceNativeId;
    QVector<IpAddress> servers;
    QStringList searchDomains;
    std::optional<bool> useAutomatic;
};
struct FirewallSettings {
    QString interfaceNativeId;
    QUuid ownerId;
    QVector<FirewallRule> rules;
};
using PlatformChangeValue =
    std::variant<AddressConfiguration, RouteConfiguration, ResolverSettings, FirewallSettings>;
struct PlatformChange {
    QUuid id;
    QString targetHost;
    PlatformChangeValue value;
    PlatformFeature feature() const;
    QString interfaceNativeId() const;
    Status validate() const;
};
class PrivilegePermit;
class INetworkPlatform {
  public:
    virtual ~INetworkPlatform() = default;
    virtual PlatformDescriptor descriptor() const = 0;
    virtual FeatureState featureState(PlatformFeature feature) const = 0;
    virtual Result<QVector<Observation<NetworkInterface>>> interfaces(const TaskContext &context) = 0;
    virtual Result<QVector<Observation<InterfaceAddress>>> addresses(const QString &nativeId,
                                                                     const TaskContext &context) = 0;
    virtual Result<QVector<Observation<Route>>> routes(const TaskContext &context) = 0;
    virtual Result<QVector<Observation<ResolverConfiguration>>> resolvers(const TaskContext &context) = 0;
    virtual Result<QVector<Observation<DhcpLease>>> leases(const TaskContext &context);
    virtual Result<QVector<Observation<NeighborRecord>>> neighbors(const TaskContext &context);
    virtual Result<QVector<Observation<WiFiObservation>>> wifi(const TaskContext &context);
    virtual Result<QVector<Observation<SocketObservation>>> sockets(const TaskContext &context);
    virtual Result<Observation<FirewallInventory>> firewall(const TaskContext &context);
    virtual Result<QVector<Observation<InterfaceCounters>>> traffic(const TaskContext &context);
    virtual Result<Observation<ProxyObservation>> proxy(const TaskContext &context);
    virtual Result<QVector<Observation<RoutingRule>>> routingRules(const TaskContext &context);
    virtual Result<QVector<NetworkOwnership>> ownership(const TaskContext &context);
    virtual Result<PlatformChangeValue> configuration(PlatformFeature feature, const QString &nativeId,
                                                      const TaskContext &context);
    virtual Status apply(const PlatformChange &change, const PrivilegePermit &permit,
                         const TaskContext &context) = 0;
};
QString platformFeatureName(PlatformFeature feature);
} // namespace netraxis
