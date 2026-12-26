#pragma once
#include "RouterMappingPlan.h"
#include "topology/Ipv6Path.h"
namespace netraxis {
struct Ipv6FirewallHop {
    QUuid routerId;
    QString sourceZone, destinationZone, schemaId;
    RouterProbeReport capabilities;
    Evidence forwardingEvidence;
};
struct Ipv6ExposurePlan {
    QVector<PlannedSetting> rules;
    QStringList blockers, warnings;
};
Ipv6ExposurePlan planIpv6Exposure(const ServicePublishIntent &, const ListeningService &,
                                  const PlatformSnapshot &, const QVector<Ipv6FirewallHop> &);
} // namespace netraxis
