#pragma once
#include "HostModels.h"
namespace netraxis {
enum class ConfigurationSource { Unknown, System, User, Device };
template <class T> struct ConfiguredObserved {
    std::optional<T> configured;
    std::optional<T> observed;
};
struct ResolverConfiguration {
    QUuid interfaceId;
    ConfiguredObserved<QVector<IpAddress>> servers;
    QStringList searchDomains;
    ConfigurationSource source = ConfigurationSource::Unknown;
    Status validate() const;
};
struct DhcpLease {
    QUuid interfaceId;
    std::optional<IpAddress> server, address;
    QDateTime acquiredAt, expiresAt;
    Status validate() const;
};
struct WiFiState {
    QUuid interfaceId;
    QByteArray ssid, bssid;
    std::optional<int> signalDbm;
    std::optional<quint32> frequencyMHz;
    Status validate() const;
};
struct VpnLink {
    QUuid id, interfaceId;
    QString name, provider;
    std::optional<bool> connected;
    ConfiguredObserved<QStringList> routedPrefixes;
    Status validate() const;
};
} // namespace netraxis
