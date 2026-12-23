#include "RouterIdentityMatch.h"
#include "CapabilityCache.h"
namespace netraxis {
RouterIdentityDecision matchRouterIdentity(const RouterIdentityBinding &binding, const RouterCall &call,
                                           const RouterIdentity &identity, const QByteArray &certificate) {
    auto valid = binding.validate();
    auto reported = identity.validate(call.profile.id);
    if (!valid || !reported || binding.routerId != call.profile.id ||
        binding.adapterId != call.profile.adapterId ||
        binding.profileRevision != capabilityCacheKey(call).profileRevision)
        return {RouterIdentityMatch::Conflict, false, "The profile, adapter or approved endpoint changed."};
    const bool fresh = identity.evidence && identity.evidence->freshness() == Freshness::Fresh;
    if (fresh && !binding.stableDeviceId.isEmpty() && !identity.stableDeviceId.isEmpty() &&
        binding.stableDeviceId != identity.stableDeviceId)
        return {RouterIdentityMatch::Conflict, false,
                "The reported hardware identity differs from the enrolled router."};
    if (!binding.certificateSha256.isEmpty() && !certificate.isEmpty() &&
        binding.certificateSha256 != certificate)
        return {RouterIdentityMatch::Conflict, false,
                "The router TLS identity changed; explicit trust review is required."};
    const bool strong =
        (fresh && !binding.stableDeviceId.isEmpty() && binding.stableDeviceId == identity.stableDeviceId) ||
        (!binding.certificateSha256.isEmpty() && binding.certificateSha256 == certificate);
    if (!strong)
        return {RouterIdentityMatch::Unverified, false,
                "An address, manufacturer or model alone cannot identify a physical router."};
    if (binding.networkSignature != call.workspace.environmentSignature)
        return {RouterIdentityMatch::NetworkConfirmationRequired, false,
                "The device identity matches on a different network. Confirm this connection before using "
                "saved credentials."};
    return {RouterIdentityMatch::SameDevice,
            call.profile.endpoint.scheme() == "https" && !binding.certificateSha256.isEmpty() &&
                binding.certificateSha256 == certificate,
            "The approved device or TLS identity matches on the same network."};
}
} // namespace netraxis
