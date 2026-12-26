#pragma once
#include "RoutePath.h"
#include "NatTopology.h"
namespace netraxis {
struct Ipv6Path {
    QUuid interfaceId, routeId;
    QString source, gateway;
    QVector<Evidence> evidence;
    QStringList dependencies;
};
QVector<Ipv6Path> ipv6RoutedPaths(const PlatformSnapshot &);
Status attachIpv6Paths(TopologyGraph &, const PlatformSnapshot &);
} // namespace netraxis
