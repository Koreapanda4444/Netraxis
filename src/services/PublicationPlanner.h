#pragma once
#include "Ipv6ExposurePlan.h"
namespace netraxis {
struct PublicationInputs {
    PlatformSnapshot snapshot;
    TopologyGraph graph;
    QVector<RouterTopologyFacts> routers;
    QMap<QUuid, RouterMappingContext> mappings;
    QVector<DhcpReservation> reservations;
    QVector<Ipv6FirewallHop> ipv6Firewalls;
    std::optional<PublicIpObservation> publicIp;
};
PublicationDraft planServicePublication(const ServicePublishIntent &, const ListeningService &,
                                        const PublicationInputs &);
} // namespace netraxis
