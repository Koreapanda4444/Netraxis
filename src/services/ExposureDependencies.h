#pragma once
#include "ServiceReachability.h"
#include "topology/CgnatAssessment.h"
namespace netraxis {
enum class ExposureRequirement {
    Listener,
    HostFirewall,
    StableAddress,
    PortMapping,
    RouterFirewall,
    UpstreamControl,
    ExternalVerification
};
enum class RequirementState { Satisfied, NeedsChange, Unknown, Blocked };
struct ExposureDependency {
    ExposureRequirement kind;
    RequirementState state;
    QUuid targetId;
    QString explanation;
    QVector<Evidence> evidence;
    bool beforeApply = true;
};
struct ExposureAnalysis {
    QVector<ExposureDependency> dependencies;
    QStringList warnings;
    bool blocked() const;
};
ExposureAnalysis analyzeInternetExposure(const ListeningService &, const PlatformSnapshot &,
                                         const RouterChain &, const CgnatAssessment &, bool ipv6);
} // namespace netraxis
