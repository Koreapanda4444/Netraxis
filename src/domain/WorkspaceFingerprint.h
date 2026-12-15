#pragma once
#include "HostModels.h"
#include <QJsonObject>
namespace netraxis {
enum class NetworkSignalKind { Ssid, Bssid, GatewayMac, GatewayAddress, DhcpServer, Subnet };
struct NetworkSignal {
    NetworkSignalKind kind;
    QString value, source;
    QDateTime observedAt;
    Status validate() const;
};
struct NetworkFingerprint {
    QString hostIdentity, nativeInterfaceId;
    QUuid interfaceId;
    QDateTime observedAt;
    QVector<NetworkSignal> factors;
    bool complete = false;
    Status validate() const;
    QByteArray digest() const;
    QJsonObject toJson() const;
    static Result<NetworkFingerprint> fromJson(const QJsonObject &object);
};
QString networkSignalName(NetworkSignalKind kind);
} // namespace netraxis
