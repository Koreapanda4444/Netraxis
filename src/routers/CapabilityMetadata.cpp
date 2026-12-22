#include "CapabilityMetadata.h"
namespace netraxis {
Status CapabilityMetadata::validate() const {
    bool invalid =
        int(kind) < 0 || int(kind) > int(RouterCapabilityKind::Backup) || operatingSystem.size() > 256 ||
        limitation.size() > 2048 || protocols.size() > 16 || dependencies.size() > 16 ||
        minimumVersion.segmentCount() > 8 || maximumVersion.segmentCount() > 8 ||
        (!minimumVersion.isNull() && !maximumVersion.isNull() && minimumVersion > maximumVersion) ||
        (requiresAdministrator && !requiresAuthentication);
    QSet<RouterCapabilityKind> seen;
    for (auto dependency : dependencies) {
        invalid |= dependency == kind || int(dependency) < 0 ||
                   int(dependency) > int(RouterCapabilityKind::Backup) || seen.contains(dependency);
        seen.insert(dependency);
    }
    for (const auto &protocol : protocols)
        invalid |= protocol.isEmpty() || protocol.size() > 64;
    for (auto version : {minimumVersion, maximumVersion})
        for (int segment : version.segments())
            invalid |= segment < 0;
    return invalid ? Status::failure({ErrorCode::InvalidInput, "Capability prerequisites are inconsistent.",
                                      false, "router_capability"})
                   : success();
}
QStringList unmetPrerequisites(const CapabilityMetadata &metadata, const CapabilityEnvironment &environment) {
    QStringList reasons;
    if (!metadata.validate())
        return {"Invalid capability prerequisites."};
    if (!metadata.operatingSystem.isEmpty() && metadata.operatingSystem != environment.operatingSystem)
        reasons << "The reported device OS does not match this feature.";
    if ((!metadata.minimumVersion.isNull() || !metadata.maximumVersion.isNull()) &&
        environment.operatingSystemVersion.isNull())
        reasons << "The device OS version is unreported.";
    else {
        if (!metadata.minimumVersion.isNull() && environment.operatingSystemVersion < metadata.minimumVersion)
            reasons << "The device OS is older than this feature requires.";
        if (!metadata.maximumVersion.isNull() && environment.operatingSystemVersion > metadata.maximumVersion)
            reasons << "This feature is not verified for the reported device OS version.";
    }
    if (!metadata.protocols.isEmpty() && !metadata.protocols.contains(environment.protocol))
        reasons << "The selected management protocol does not provide this feature.";
    if (metadata.requiresAuthentication && !environment.authenticated)
        reasons << "Authentication is required.";
    if (metadata.requiresAdministrator && !environment.administrator)
        reasons << "A router administrator session is required.";
    for (auto dependency : metadata.dependencies)
        if (!environment.available.contains(dependency))
            reasons << "Required feature: " + routerCapabilityName(dependency) + ".";
    return reasons;
}
RouterCapability effectiveCapability(RouterCapability capability, const CapabilityMetadata &metadata,
                                     const CapabilityEnvironment &environment, const QDateTime &now) {
    if (capability.kind != metadata.kind || !metadata.validate()) {
        capability.canRead = capability.canWrite = false;
        capability.state = {Availability::Unknown, Verification::Unverified,
                            "Capability metadata does not match the requested feature."};
        return capability;
    }
    auto requirements = metadata;
    requirements.requiresAuthentication |= capability.requiresAuthentication;
    requirements.requiresAdministrator |= capability.requiresAdministrator;
    auto reasons = unmetPrerequisites(requirements, environment);
    if (capability.evidence && capability.evidence->freshness(now) != Freshness::Fresh)
        reasons << "Capability evidence has expired. Refresh this router.";
    if (!reasons.isEmpty()) {
        capability.canRead = capability.canWrite = false;
        capability.state = {requirements.requiresAuthentication && !environment.authenticated
                                ? Availability::RequiresAuth
                            : requirements.requiresAdministrator && !environment.administrator
                                ? Availability::RequiresElevation
                                : Availability::Unknown,
                            Verification::Unverified, reasons.join(' ')};
    }
    return capability;
}
} // namespace netraxis
