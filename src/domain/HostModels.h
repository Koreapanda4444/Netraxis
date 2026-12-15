#pragma once
#include "NetworkValues.h"
#include <QDateTime>
#include <QUuid>
#include <QVector>
#include <optional>
namespace netraxis {
enum class InterfaceKind { Unknown, Ethernet, Wireless, Loopback, Tunnel, Virtual };
enum class AddressOrigin { Unknown, Static, Dhcp, Slaac };
enum class WorkspacePolicy { ManualOnly, RecognizeWhenConfident };
struct NetworkWorkspace {
    QUuid id;
    QString name;
    QDateTime createdAt;
    QString description;
    bool enabled = true;
    WorkspacePolicy policy = WorkspacePolicy::RecognizeWhenConfident;
    QDateTime updatedAt;
    Status validate() const;
};
struct Host {
    QUuid id;
    QString nativeId, name, platform;
    Status validate() const;
};
struct InterfaceAddress {
    std::optional<IpAddress> address;
    int prefix = -1;
    AddressOrigin origin = AddressOrigin::Unknown;
    QDateTime preferredUntil, validUntil;
    Status validate() const;
};
struct NetworkInterface {
    QUuid id, hostId;
    QString nativeId, name;
    InterfaceKind kind = InterfaceKind::Unknown;
    std::optional<bool> operational;
    std::optional<quint32> mtu;
    QByteArray hardwareAddress;
    QVector<InterfaceAddress> addresses;
    Status validate() const;
};
struct Route {
    QUuid id, interfaceId;
    std::optional<IpSubnet> destination;
    std::optional<IpAddress> gateway;
    std::optional<quint32> metric;
    QString nativeTable;
    Status validate() const;
};
} // namespace netraxis
