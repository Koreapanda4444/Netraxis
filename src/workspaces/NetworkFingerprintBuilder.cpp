#include "NetworkFingerprintBuilder.h"
#include <QSet>
namespace netraxis {
namespace {
QString unscoped(const IpAddress &address) {
    auto ip = address.native();
    ip.setScopeId({});
    return ip.toString();
}
bool fresh(const Evidence &e, const QDateTime &now) {
    return e.freshness(now) == Freshness::Fresh && !e.errorCode;
}
} // namespace
Result<QVector<NetworkFingerprint>> NetworkFingerprintBuilder::build(const PlatformSnapshot &snapshot,
                                                                     const QDateTime &now) {
    if (!snapshot.interfaces.observations || !snapshot.routes.observations ||
        snapshot.completedAt.msecsTo(now) < 0 || snapshot.completedAt.msecsTo(now) >= 10000)
        return Result<QVector<NetworkFingerprint>>::failure(
            {ErrorCode::Network,
             "Fresh interface and default-route observations are required to identify this network.", true,
             "workspace_fingerprint"});
    if (snapshot.interfaces.observations->size() > 1024)
        return Result<QVector<NetworkFingerprint>>::failure(
            {ErrorCode::InvalidInput, "The interface inventory exceeds the recognition limit.", false,
             "workspace_fingerprint"});
    QVector<NetworkFingerprint> result;
    for (const auto &item : *snapshot.interfaces.observations) {
        const auto &nic = item.value;
        if (!nic.operational.value_or(false) || nic.kind == InterfaceKind::Loopback ||
            nic.kind == InterfaceKind::Tunnel || nic.kind == InterfaceKind::Virtual ||
            !fresh(item.evidence, now))
            continue;
        NetworkFingerprint fingerprint{snapshot.capabilities.platform.hostIdentity,
                                       nic.nativeId,
                                       nic.id,
                                       snapshot.completedAt,
                                       {},
                                       true};
        QSet<QString> seen;
        QSet<QString> gateways;
        auto add = [&](NetworkSignalKind kind, QString value, const Evidence &e) {
            NetworkSignal signal{kind, std::move(value), e.source, e.observedAt};
            auto key = QString::number(int(kind)) + ":" + signal.value;
            if (signal.validate() && e.freshness(now) == Freshness::Fresh && !seen.contains(key) &&
                fingerprint.factors.size() < 128) {
                seen.insert(key);
                fingerprint.factors.push_back(signal);
            }
        };
        for (const auto &route : *snapshot.routes.observations)
            if (route.value.interfaceId == nic.id && route.value.destination &&
                route.value.destination->prefix() == 0 && fresh(route.evidence, now)) {
                if (route.value.gateway) {
                    auto gateway = unscoped(*route.value.gateway);
                    gateways.insert(gateway);
                    add(NetworkSignalKind::GatewayAddress, gateway, route.evidence);
                }
            }
        if (gateways.isEmpty())
            continue;
        for (const auto &address : nic.addresses)
            if (address.address && !address.address->native().isLoopback() &&
                !address.address->native().isLinkLocal() && !address.address->native().isNull()) {
                auto subnet =
                    IpSubnet::parse(unscoped(*address.address) + "/" + QString::number(address.prefix));
                if (subnet)
                    add(NetworkSignalKind::Subnet, subnet.value().text(), item.evidence);
            }
        if (snapshot.neighbors.observations)
            for (const auto &neighbor : *snapshot.neighbors.observations) {
                const auto &v = neighbor.value;
                if (v.interfaceId == nic.id && v.address && gateways.contains(unscoped(*v.address)) &&
                    fresh(neighbor.evidence, now) && v.state.toLower() != "failed" &&
                    v.state.toLower() != "incomplete")
                    add(NetworkSignalKind::GatewayMac, QString::fromLatin1(v.hardwareAddress.toHex()),
                        neighbor.evidence);
            }
        if (snapshot.wifi.observations)
            for (const auto &wifi : *snapshot.wifi.observations)
                if (wifi.value.nativeInterfaceId == nic.nativeId && wifi.value.connected.value_or(false) &&
                    fresh(wifi.evidence, now)) {
                    if (!wifi.value.ssid.isEmpty())
                        add(NetworkSignalKind::Ssid, QString::fromLatin1(wifi.value.ssid.toHex()),
                            wifi.evidence);
                    if (!wifi.value.bssid.isEmpty())
                        add(NetworkSignalKind::Bssid, QString::fromLatin1(wifi.value.bssid.toHex()),
                            wifi.evidence);
                }
        if (snapshot.leases.observations)
            for (const auto &lease : *snapshot.leases.observations)
                if (lease.value.interfaceId == nic.id && lease.value.server && fresh(lease.evidence, now))
                    add(NetworkSignalKind::DhcpServer, unscoped(*lease.value.server), lease.evidence);
        fingerprint.complete = snapshot.interfaces.state.verification == Verification::Healthy &&
                               snapshot.routes.state.verification == Verification::Healthy;
        auto valid = fingerprint.validate();
        if (!valid)
            return Result<QVector<NetworkFingerprint>>::failure(valid.error());
        result.push_back(fingerprint);
    }
    return Result<QVector<NetworkFingerprint>>::success(result);
}
} // namespace netraxis
