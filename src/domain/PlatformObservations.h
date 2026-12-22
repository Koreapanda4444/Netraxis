#pragma once
#include "DeviceModels.h"
#include <QJsonObject>
namespace netraxis {
struct NeighborRecord {
    QUuid interfaceId;
    QString nativeInterfaceId;
    std::optional<IpAddress> address;
    QByteArray hardwareAddress;
    QString state;
    std::optional<bool> router;
};
struct WiFiObservation {
    QString nativeInterfaceId;
    QByteArray ssid, bssid;
    std::optional<int> signalDbm;
    std::optional<quint32> channel;
    std::optional<quint64> receiveBitsPerSecond, transmitBitsPerSecond;
    std::optional<bool> connected = false;
    QString limitation;
    std::optional<quint32> frequencyMHz;
};
struct SocketObservation {
    Transport transport = Transport::Tcp;
    std::optional<IpAddress> localAddress, remoteAddress;
    quint16 localPort = 0, remotePort = 0;
    QString state;
    quint64 processId = 0;
    QString executable;
    bool processVisible = false;
};
struct FirewallRecord {
    QString nativeId, name, ownerTag, direction, action, protocol, localPorts, remotePorts, application;
    bool enabled = false;
    QJsonObject native;
};
struct FirewallInventory {
    QJsonObject profiles;
    QVector<FirewallRecord> rules;
};
struct InterfaceCounters {
    QString nativeInterfaceId;
    quint64 receivedBytes = 0, transmittedBytes = 0, receivedPackets = 0, transmittedPackets = 0;
    std::optional<double> receiveBytesPerSecond, transmitBytesPerSecond;
    bool resetDetected = false;
};
struct ProxyObservation {
    QString source;
    QJsonObject settings;
};
struct RoutingRule {
    int family = 0;
    quint32 priority = 0, table = 0;
    QString source, destination, action;
    QJsonObject selectors;
};
struct NetworkOwnership {
    QString nativeInterfaceId, manager;
    bool managed = false;
    bool canPersist = false;
};
} // namespace netraxis
