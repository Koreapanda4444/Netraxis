#pragma once
#include "PublicIp.h"
namespace netraxis {
enum class CgnatLikelihood { Unknown, NoIndication, Possible, Likely };
struct CgnatAssessment {
    CgnatLikelihood likelihood = CgnatLikelihood::Unknown;
    bool blocksAutomaticPublish = true;
    QStringList reasons;
    QVector<Evidence> evidence;
};
CgnatAssessment assessCgnat(const RouterChain &, const WorkspaceContext &,
                            const std::optional<PublicIpObservation> & = {});
} // namespace netraxis
