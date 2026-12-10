#include "NetworkPlatform.h"
#include <QSet>
namespace netraxis {
PlatformFeature PlatformChange::feature() const {
    return std::visit(
        [](const auto &v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, AddressConfiguration>)
                return PlatformFeature::AddressWrite;
            else if constexpr (std::is_same_v<T, RouteConfiguration>)
                return PlatformFeature::RouteWrite;
            else if constexpr (std::is_same_v<T, ResolverSettings>)
                return PlatformFeature::ResolverWrite;
            else
                return PlatformFeature::FirewallWrite;
        },
        value);
}
QString PlatformChange::interfaceNativeId() const {
    return std::visit([](const auto &v) { return v.interfaceNativeId; }, value);
}
Status PlatformChange::validate() const {
    auto invalid = []() {
        return Status::failure(
            {ErrorCode::InvalidInput, "Invalid native configuration request.", false, "platform"});
    };
    if (id.isNull() || targetHost.isEmpty() || targetHost.size() > 256 || interfaceNativeId().isEmpty() ||
        interfaceNativeId().size() > 1024)
        return invalid();
    for (auto c : interfaceNativeId())
        if (c.isNull() || c.category() == QChar::Other_Control)
            return invalid();
    return std::visit(
        [&](const auto &v) -> Status {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, AddressConfiguration>) {
                if (v.addresses.size() > 4096)
                    return invalid();
                QSet<QString> seen;
                for (const auto &a : v.addresses) {
                    auto valid = a.validate();
                    if (!valid)
                        return valid;
                    auto key = a.address->text() + "/" + QString::number(a.prefix);
                    if (seen.contains(key))
                        return invalid();
                    seen.insert(key);
                }
            } else if constexpr (std::is_same_v<T, RouteConfiguration>) {
                if (v.routes.size() > 4096)
                    return invalid();
                for (const auto &r : v.routes) {
                    auto valid = r.validate();
                    if (!valid)
                        return valid;
                }
            } else if constexpr (std::is_same_v<T, FirewallSettings>) {
                if (v.ownerId.isNull() || v.interfaceNativeId != v.ownerId.toString(QUuid::WithoutBraces) ||
                    v.rules.size() > 512)
                    return invalid();
                QSet<QUuid> seen;
                for (const auto &rule : v.rules) {
                    auto valid = rule.validate();
                    if (!valid)
                        return valid;
                    if (rule.ownerId != v.ownerId || !rule.nativeId.isEmpty() || seen.contains(rule.id))
                        return invalid();
                    seen.insert(rule.id);
                }
                return success();
            } else {
                ResolverConfiguration config;
                config.interfaceId = id;
                config.source = ConfigurationSource::User;
                config.servers.configured = v.servers;
                config.searchDomains = v.searchDomains;
                return config.validate();
            }
            return success();
        },
        value);
}
Result<PlatformChangeValue> INetworkPlatform::configuration(PlatformFeature, const QString &,
                                                            const TaskContext &context) {
    auto ready = context.check();
    return Result<PlatformChangeValue>::failure(
        ready ? Error{ErrorCode::Unsupported, "This provider cannot capture restorable configuration.", false,
                      "platform"}
              : ready.error());
}
namespace {
Error missing(const TaskContext &context) {
    auto ready = context.check();
    return ready ? Error{ErrorCode::Unsupported, "The native provider is not available for this operation.",
                         false, "platform"}
                 : ready.error();
}
} // namespace
Result<QVector<Observation<DhcpLease>>> INetworkPlatform::leases(const TaskContext &c) {
    return Result<QVector<Observation<DhcpLease>>>::failure(missing(c));
}
Result<QVector<Observation<NeighborRecord>>> INetworkPlatform::neighbors(const TaskContext &c) {
    return Result<QVector<Observation<NeighborRecord>>>::failure(missing(c));
}
Result<QVector<Observation<WiFiObservation>>> INetworkPlatform::wifi(const TaskContext &c) {
    return Result<QVector<Observation<WiFiObservation>>>::failure(missing(c));
}
Result<QVector<Observation<SocketObservation>>> INetworkPlatform::sockets(const TaskContext &c) {
    return Result<QVector<Observation<SocketObservation>>>::failure(missing(c));
}
Result<Observation<FirewallInventory>> INetworkPlatform::firewall(const TaskContext &c) {
    return Result<Observation<FirewallInventory>>::failure(missing(c));
}
Result<QVector<Observation<InterfaceCounters>>> INetworkPlatform::traffic(const TaskContext &c) {
    return Result<QVector<Observation<InterfaceCounters>>>::failure(missing(c));
}
Result<Observation<ProxyObservation>> INetworkPlatform::proxy(const TaskContext &c) {
    return Result<Observation<ProxyObservation>>::failure(missing(c));
}
Result<QVector<Observation<RoutingRule>>> INetworkPlatform::routingRules(const TaskContext &c) {
    return Result<QVector<Observation<RoutingRule>>>::failure(missing(c));
}
Result<QVector<NetworkOwnership>> INetworkPlatform::ownership(const TaskContext &c) {
    return Result<QVector<NetworkOwnership>>::failure(missing(c));
}
QString platformFeatureName(PlatformFeature feature) {
    switch (feature) {
    case PlatformFeature::Interfaces:
        return "Interfaces";
    case PlatformFeature::Addresses:
        return "Addresses";
    case PlatformFeature::Routes:
        return "Routes";
    case PlatformFeature::Resolvers:
        return "DNS configuration";
    case PlatformFeature::Events:
        return "System network events";
    case PlatformFeature::AddressWrite:
        return "Address changes";
    case PlatformFeature::RouteWrite:
        return "Route changes";
    case PlatformFeature::ResolverWrite:
        return "DNS changes";
    case PlatformFeature::Dhcp:
        return "DHCP client state";
    case PlatformFeature::Neighbors:
        return "ARP / NDP neighbors";
    case PlatformFeature::WiFi:
        return "Wi-Fi observations";
    case PlatformFeature::Sockets:
        return "Sockets and listeners";
    case PlatformFeature::Processes:
        return "Socket process metadata";
    case PlatformFeature::Firewall:
        return "Firewall inventory";
    case PlatformFeature::FirewallWrite:
        return "Firewall changes";
    case PlatformFeature::Traffic:
        return "Interface traffic counters";
    case PlatformFeature::Proxy:
        return "System proxy";
    case PlatformFeature::Secrets:
        return "Credential store";
    case PlatformFeature::Vpn:
        return "VPN configuration";
    }
    return "Unknown feature";
}
} // namespace netraxis
