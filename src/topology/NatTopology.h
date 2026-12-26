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
struct RouterChain {
    QVector<RouterTopologyFacts> hops;
    bool relationshipsConfirmed = false, terminalPublicCandidate = false;
    int configuredNatCount = 0;
    QStringList uncertainties;
    bool publishablePath() const {
        return !hops.isEmpty() && relationshipsConfirmed && terminalPublicCandidate &&
               uncertainties.isEmpty();
    }
};
RouterChain traceRouterChain(const TopologyGraph &, const QVector<RouterTopologyFacts> &,
                             const QUuid &firstRouter);
} // namespace netraxis
