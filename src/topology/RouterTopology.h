#pragma once
#include "TopologyGraph.h"
namespace netraxis {
struct RouterUplink {
    QString interfaceName;
    TopologyAddress address;
    std::optional<IpAddress> gateway;
    QByteArray gatewayHardwareAddress;
    std::optional<bool> masquerade;
};
struct RouterTopologyFacts {
    QUuid routerId;
    QString stableIdentity;
    QVector<TopologyAddress> lan;
    QVector<QByteArray> lanHardwareAddresses;
    QVector<RouterUplink> uplinks;
    Evidence evidence;
    Status validate() const;
    static Result<RouterTopologyFacts> openWrt(const QUuid &, const QString &identity,
                                               const QJsonObject &interfaces, const QJsonObject &firewall,
                                               const Evidence &);
};
Status attachRouterRelationships(TopologyGraph &, const QVector<RouterTopologyFacts> &);
} // namespace netraxis
