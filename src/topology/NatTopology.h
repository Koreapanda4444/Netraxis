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
struct DoubleNatFinding {
    QUuid innerRouter, outerRouter;
    bool validated = false;
    QString explanation;
    QVector<Evidence> evidence;
};
QVector<DoubleNatFinding> detectDoubleNat(const TopologyGraph &, const QVector<RouterTopologyFacts> &);
} // namespace netraxis
