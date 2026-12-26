#include "ExposureDependencies.h"
namespace netraxis {
bool ExposureAnalysis::blocked() const {
    for (const auto &d : dependencies)
        if (d.beforeApply && (d.state == RequirementState::Blocked || d.state == RequirementState::Unknown))
            return true;
    return false;
}
ExposureAnalysis analyzeInternetExposure(const ListeningService &service, const PlatformSnapshot &s,
                                         const RouterChain &chain, const CgnatAssessment &cgnat, bool ipv6) {
    ExposureAnalysis a;
    auto lan = lanServiceReachability(service, s);
    a.dependencies << ExposureDependency{
        ExposureRequirement::Listener,
        lan.targets.isEmpty() ? RequirementState::Blocked : RequirementState::Satisfied,
        service.id,
        "A fresh listener must bind an address reachable from the intended path.",
        lan.evidence,
        true};
    a.dependencies << ExposureDependency{
        ExposureRequirement::HostFirewall,
        RequirementState::NeedsChange,
        service.hostId,
        "Review an owned inbound rule; effective firewall policy still requires path verification.",
        {},
        true};
    a.dependencies << ExposureDependency{ExposureRequirement::StableAddress,
                                         RequirementState::Unknown,
                                         service.hostId,
                                         "Confirm a static target or a supported DHCP reservation.",
                                         {},
                                         true};
    if (ipv6) {
        bool candidate = false;
        for (const auto &t : lan.targets) {
            auto ip = IpAddress::parse(t.address);
            if (ip && !ip.value().isV4() && classifyAddress(ip.value()) == AddressClass::PublicCandidate)
                candidate = true;
        }
        a.dependencies << ExposureDependency{ExposureRequirement::UpstreamControl,
                                             candidate ? RequirementState::Unknown
                                                       : RequirementState::Blocked,
                                             {},
                                             "IPv6 needs global addressing, routed-prefix continuity and "
                                             "control of each forwarding firewall; NAT is not assumed.",
                                             {},
                                             true};
    } else {
        a.dependencies << ExposureDependency{ExposureRequirement::UpstreamControl,
                                             !chain.publishablePath() || cgnat.blocksAutomaticPublish
                                                 ? RequirementState::Blocked
                                                 : RequirementState::Satisfied,
                                             {},
                                             "Every IPv4 upstream segment must be known; CGNAT and "
                                             "unresolved upstream paths block automatic publication.",
                                             cgnat.evidence,
                                             true};
        for (const auto &hop : chain.hops) {
            if (hop.uplinks.size() != 1)
                continue;
            auto nat = hop.uplinks[0].masquerade;
            a.dependencies << ExposureDependency{
                nat == true ? ExposureRequirement::PortMapping : ExposureRequirement::RouterFirewall,
                nat.has_value() ? RequirementState::NeedsChange : RequirementState::Unknown,
                hop.routerId,
                nat == true ? "Create an owned mapping to the next inward target."
                            : "Review routed IPv4 forwarding policy on this router.",
                {hop.evidence},
                true};
        }
    }
    a.dependencies << ExposureDependency{ExposureRequirement::ExternalVerification,
                                         RequirementState::Unknown,
                                         service.id,
                                         "A probe from an independent external observer is required; local "
                                         "public-IP hairpin tests cannot establish Internet ingress.",
                                         {},
                                         false};
    a.warnings = lan.reasons;
    a.warnings << "Opening configuration can expose a service; application authentication and updates remain "
                  "the operator's responsibility.";
    return a;
}
} // namespace netraxis
