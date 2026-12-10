#pragma once
#include "HostModels.h"
#include <QUrl>
namespace netraxis {
struct RouterProfile {
    QUuid id, workspaceId;
    QString name, adapterId, credentialRef;
    QUrl endpoint;
    bool plaintextAcknowledged = false;
    Status validate() const;
};
struct LanDevice {
    QUuid id, workspaceId;
    QString name;
    QByteArray hardwareAddress;
    QVector<IpAddress> addresses;
    Status validate() const;
};
struct Service {
    QUuid id, hostId;
    QString name;
    QVector<Endpoint> listeners;
    Status validate() const;
};
enum class RuleAction { Allow, Deny };
enum class Direction { Inbound, Outbound };
struct FirewallRule {
    QUuid id, ownerId;
    QString nativeId, name;
    RuleAction action = RuleAction::Allow;
    Direction direction = Direction::Inbound;
    std::optional<Transport> transport;
    QVector<quint16> ports;
    QVector<IpSubnet> peers;
    Status validate() const;
};
struct PortMapping {
    QUuid id, routerId, serviceId, ownerId;
    std::optional<Endpoint> internal;
    quint16 externalPort = 0;
    Status validate() const;
};
} // namespace netraxis
