#include "FingerprintScore.h"
#include <QMap>
#include <QSet>
namespace netraxis {
FingerprintScore FingerprintScoring::compare(const NetworkFingerprint &saved,
                                             const NetworkFingerprint &current, const QDateTime &now) {
    FingerprintScore result;
    if (!saved.validate() || !current.validate()) {
        result.reasons << "Invalid recognition evidence.";
        return result;
    }
    QMap<NetworkSignalKind, QSet<QString>> known, observed;
    for (const auto &factor : saved.factors)
        known[factor.kind].insert(factor.value);
    for (const auto &factor : current.factors)
        observed[factor.kind].insert(factor.value);
    auto overlap = [&](NetworkSignalKind kind) {
        auto a = known.value(kind);
        a.intersect(observed.value(kind));
        return !a.isEmpty();
    };
    bool gatewayMatched = overlap(NetworkSignalKind::GatewayMac);
    const QMap<NetworkSignalKind, int> weights{
        {NetworkSignalKind::Ssid, 15},       {NetworkSignalKind::Bssid, 45},
        {NetworkSignalKind::GatewayMac, 50}, {NetworkSignalKind::GatewayAddress, 5},
        {NetworkSignalKind::DhcpServer, 10}, {NetworkSignalKind::Subnet, 10}};
    for (auto it = weights.cbegin(); it != weights.cend(); ++it) {
        const auto kind = it.key();
        if (!known.contains(kind))
            continue;
        if (!observed.contains(kind)) {
            result.reasons << networkSignalName(kind) + ": unavailable in the current observation.";
            continue;
        }
        if (overlap(kind)) {
            result.score += it.value();
            ++result.matchedKinds;
            result.reasons << networkSignalName(kind) + ": matched.";
            if (kind == NetworkSignalKind::GatewayMac || kind == NetworkSignalKind::Bssid)
                result.strongAnchor = true;
        } else {
            result.reasons << networkSignalName(kind) + ": differs from the saved network.";
            if (kind == NetworkSignalKind::Ssid || kind == NetworkSignalKind::GatewayMac ||
                (kind == NetworkSignalKind::Bssid && !gatewayMatched))
                result.conflict = true;
            else if (kind == NetworkSignalKind::Bssid)
                result.score -= 10;
        }
    }
    bool currentFresh = current.observedAt.msecsTo(now) >= 0 && current.observedAt.msecsTo(now) < 10000;
    for (const auto &factor : current.factors)
        currentFresh &= factor.observedAt.msecsTo(now) >= 0 && factor.observedAt.msecsTo(now) < 10000;
    result.score = qBound(0, result.score, 100);
    result.automaticEligible = !result.conflict && result.strongAnchor && result.matchedKinds >= 3 &&
                               result.score >= 65 && current.complete && currentFresh;
    if (result.conflict)
        result.reasons << "Conflicting network identity blocks automatic recognition.";
    if (!result.strongAnchor)
        result.reasons << "SSID, subnet and private IP matches alone are insufficient.";
    if (!current.complete || !currentFresh)
        result.reasons
            << "The current network is incomplete or stale; explicit selection is required after refresh.";
    return result;
}
} // namespace netraxis
