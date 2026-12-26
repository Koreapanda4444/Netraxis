#include "CgnatAssessment.h"
namespace netraxis {
CgnatAssessment assessCgnat(const RouterChain &chain, const WorkspaceContext &context,
                            const std::optional<PublicIpObservation> &publicIp) {
    CgnatAssessment a;
    if (chain.hops.isEmpty() || !chain.hops.last().validate() || chain.hops.last().uplinks.size() != 1) {
        a.reasons << "No fresh unambiguous outer WAN report.";
        return a;
    }
    const auto &outer = chain.hops.last();
    auto ip = IpAddress::parse(outer.uplinks[0].address.address);
    a.evidence << outer.evidence;
    if (!ip || !ip.value().isV4()) {
        a.reasons << "CGNAT heuristic applies to IPv4 WAN reports.";
        return a;
    }
    auto kind = classifyAddress(ip.value());
    if (kind == AddressClass::Shared) {
        a.likelihood = CgnatLikelihood::Likely;
        a.reasons << "WAN is in RFC 6598 Shared Address Space (100.64.0.0/10). Carrier-grade NAT is likely; "
                     "shared addressing alone does not prove translation.";
    } else if (kind == AddressClass::Private) {
        a.likelihood = CgnatLikelihood::Possible;
        a.reasons << "Outermost known WAN is private. Another home router or provider NAT may exist beyond "
                     "managed devices.";
    } else if (kind == AddressClass::Special) {
        a.reasons << "WAN is special-purpose address space; public ingress cannot be assumed.";
    } else {
        a.likelihood = CgnatLikelihood::NoIndication;
        a.blocksAutomaticPublish = !chain.publishablePath();
        a.reasons << "WAN has a public candidate address. This neither rules out upstream filtering nor "
                     "proves ingress.";
    }
    if (publicIp && publicIp->validate() && publicIp->evidence.freshness() == Freshness::Fresh &&
        publicIp->context.workspaceId == context.workspaceId &&
        publicIp->context.environmentSignature == context.environmentSignature &&
        publicIp->context.generation == context.generation) {
        a.evidence << publicIp->evidence;
        if (publicIp->address != ip.value().text()) {
            if (a.likelihood == CgnatLikelihood::NoIndication)
                a.likelihood = CgnatLikelihood::Possible;
            a.blocksAutomaticPublish = true;
            a.reasons << "Public observer differs from WAN; OS-selected egress, VPN or proxy may differ. "
                         "Selected-path identity is unverified, so CGNAT is not confirmed.";
        } else
            a.reasons
                << "Observer and WAN agree; same-interface path and inbound reachability remain unverified.";
    } else
        a.reasons << "No fresh public observer for the current network context.";
    return a;
}
} // namespace netraxis
