#include "PortMapping.h"
#include "CapabilityCache.h"
namespace netraxis {
QString mappingProtocolName(MappingProtocol protocol) {
    switch (protocol) {
    case MappingProtocol::Upnp:
        return "UPnP IGD";
    case MappingProtocol::Pcp:
        return "PCP";
    case MappingProtocol::NatPmp:
        return "NAT-PMP";
    }
    return "Unknown";
}
Status MappingSpec::validate() const {
    if (ownerId.isNull() || !internalPort || !externalPort || lifetimeSeconds < 60 ||
        lifetimeSeconds > 86400 || (transport != Transport::Tcp && transport != Transport::Udp))
        return Status::failure(
            {ErrorCode::InvalidInput,
             "Choose an owner ID, TCP/UDP ports and a finite lease between 60 and 86400 seconds.", false,
             "mapping"});
    return success();
}
bool MappingLease::validFor(const GatewayObservation &target) const {
    return target.validate() && entry.owned &&
           networkSignature == target.call.workspace.environmentSignature &&
           profileRevision == capabilityCacheKey(target.call).profileRevision &&
           networkGeneration == target.call.workspace.generation && !expiry.hasExpired() &&
           expiresAt > QDateTime::currentDateTimeUtc() && observedAt <= QDateTime::currentDateTimeUtc();
}
MappingLease makeMappingLease(const GatewayObservation &target, MappingProtocol protocol, MappingEntry entry,
                              std::shared_ptr<SecretValue> nonce) {
    const auto now = QDateTime::currentDateTimeUtc();
    const auto duration = qint64(entry.spec.lifetimeSeconds) * 1000;
    return {entry,
            protocol,
            target.call.workspace.environmentSignature,
            capabilityCacheKey(target.call).profileRevision,
            target.call.workspace.generation,
            std::move(nonce),
            now,
            now.addMSecs(duration),
            now.addMSecs(duration / 2),
            QDeadlineTimer(duration),
            QDeadlineTimer(duration / 2)};
}
} // namespace netraxis
