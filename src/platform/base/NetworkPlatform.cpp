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
            else
                return PlatformFeature::ResolverWrite;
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
    }
    return "Unknown feature";
}
} // namespace netraxis
