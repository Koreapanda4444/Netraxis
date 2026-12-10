#include "PlatformReport.h"
#include <QJsonArray>
namespace netraxis {
namespace {
template <class T> QJsonObject section(const PlatformSection<T> &value) {
    QJsonObject result{
        {"availability", availabilityLabel(value.state.availability)},
        {"verification", verificationLabel(value.state.verification)},
        {"reason", value.state.reason},
        {"status", value.observations
                       ? (value.state.verification == Verification::Degraded ? "partial" : "observed")
                   : value.error ? "unavailable"
                                 : "skipped"}};
    if (value.observations) {
        result.insert("records", value.observations->size());
        QJsonArray sources;
        for (const auto &item : *value.observations)
            if (!sources.contains(item.evidence.source))
                sources.push_back(item.evidence.source);
        result.insert("sources", sources);
    }
    if (value.error) {
        result.insert("error", value.error->message);
        result.insert("errorCode", int(value.error->code));
    }
    return result;
}
} // namespace
QJsonObject platformReport(const PlatformSnapshot &snapshot) {
    QJsonArray features;
    for (const auto &feature : snapshot.capabilities.features)
        features.push_back(QJsonObject{{"name", platformFeatureName(feature.feature)},
                                       {"availability", availabilityLabel(feature.state.availability)},
                                       {"reason", feature.state.reason},
                                       {"canRead", feature.canRead},
                                       {"canWrite", feature.canWrite}});
    QJsonObject sections{
        {"interfaces", section(snapshot.interfaces)}, {"routes", section(snapshot.routes)},
        {"dns", section(snapshot.resolvers)},         {"dhcp", section(snapshot.leases)},
        {"neighbors", section(snapshot.neighbors)},   {"wifi", section(snapshot.wifi)},
        {"sockets", section(snapshot.sockets)},       {"traffic", section(snapshot.traffic)},
        {"firewall", section(snapshot.firewall)},     {"proxy", section(snapshot.proxy)},
        {"ownership", section(snapshot.ownership)},   {"routingPolicy", section(snapshot.routingRules)}};
    QJsonObject result{
        {"backend", snapshot.capabilities.platform.name},
        {"provider", snapshot.capabilities.platform.implementation},
        {"status", snapshot.interfaces.observations ? "observed" : "unavailable"},
        {"interfaces", snapshot.interfaces.observations ? snapshot.interfaces.observations->size() : 0},
        {"sections", sections},
        {"capabilities", features},
        {"startedAt", snapshot.startedAt.toString(Qt::ISODateWithMs)},
        {"completedAt", snapshot.completedAt.toString(Qt::ISODateWithMs)}};
    if (snapshot.interfaces.error)
        result.insert("error", snapshot.interfaces.error->message);
    return result;
}
} // namespace netraxis
