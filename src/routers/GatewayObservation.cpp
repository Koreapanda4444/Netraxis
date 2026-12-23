#include "GatewayObservation.h"
namespace netraxis {
namespace {
Error missing() {
    return {ErrorCode::Unsupported,
            "A fresh native default gateway and local source address on the authorized interface are "
            "required. Use the numeric gateway address for standards protocols.",
            false, "gateway"};
}
} // namespace
Status GatewayObservation::validate() const {
    auto valid = validateRouterCall(call);
    if (!valid)
        return valid;
    auto configured = IpAddress::parse(call.profile.endpoint.host());
    if (!configured || configured.value() != gateway || !call.permit.scope().contains(gateway) ||
        !call.permit.scope().contains(source) || gateway == source ||
        interfaceId != call.permit.scope().interfaceId || evidence.subjectId != interfaceId ||
        evidence.kind != EvidenceKind::Observed || evidence.freshness() != Freshness::Fresh ||
        !evidence.validate())
        return Status::failure(missing());
    return success();
}
Result<GatewayObservation> observeGateway(const PlatformSnapshot &snapshot, const RouterCall &call) {
    auto valid = validateRouterCall(call);
    if (!valid)
        return Result<GatewayObservation>::failure(valid.error());
    auto configured = IpAddress::parse(call.profile.endpoint.host());
    if (!configured || !snapshot.routes.observations || !snapshot.interfaces.observations)
        return Result<GatewayObservation>::failure(missing());
    for (const auto &route : *snapshot.routes.observations) {
        if (route.value.interfaceId != call.permit.scope().interfaceId ||
            (!route.value.destination || route.value.destination->prefix() != 0) || !route.value.gateway ||
            *route.value.gateway != configured.value() || route.evidence.kind != EvidenceKind::Observed ||
            route.evidence.freshness() != Freshness::Fresh)
            continue;
        for (const auto &nic : *snapshot.interfaces.observations) {
            if (nic.value.id != route.value.interfaceId || !nic.value.operational ||
                nic.evidence.freshness() != Freshness::Fresh)
                continue;
            for (const auto &address : nic.value.addresses) {
                if ((!address.address || address.address->isV4() != configured.value().isV4()) ||
                    !call.permit.scope().contains(*address.address))
                    continue;
                GatewayObservation value{call,         configured.value(), *address.address,
                                         nic.value.id, nic.value.name,     nic.evidence};
                auto proof = value.validate();
                if (proof)
                    return Result<GatewayObservation>::success(value);
            }
        }
    }
    return Result<GatewayObservation>::failure(missing());
}
} // namespace netraxis
