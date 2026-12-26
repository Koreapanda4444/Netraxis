#pragma once
#include "RouterTopology.h"
namespace netraxis {
enum class AddressClass { PublicCandidate, Private, Shared, Special };
AddressClass classifyAddress(const IpAddress &);
struct NatBoundary {
    QUuid routerId;
    QString interfaceName, insideAddress, outsideAddress;
    TopologyBasis basis = TopologyBasis::Inferred;
    std::optional<bool> configuredMasquerade;
    Evidence evidence;
    QString reason;
};
QVector<NatBoundary> natBoundaries(const QVector<RouterTopologyFacts> &);
} // namespace netraxis
