#include "DeviceModels.h"
#include "Identity.h"
namespace netraxis {
namespace {
Status invalid() {
    return Status::failure(
        {ErrorCode::InvalidInput, "Invalid device, service or firewall configuration.", false, "domain"});
}
} // namespace
Status RouterProfile::validate() const {
    if (id.isNull() || workspaceId.isNull() || !validName(name) || !validName(adapterId) ||
        credentialRef.size() > 256 || !endpoint.isValid() || endpoint.host().isEmpty() ||
        !endpoint.userInfo().isEmpty() || endpoint.hasQuery() || endpoint.hasFragment() ||
        endpoint.port(443) < 1 ||
        (endpoint.scheme() != "https" && !(plaintextAcknowledged && endpoint.scheme() == "http")))
        return invalid();
    return success();
}
Status LanDevice::validate() const {
    return id.isNull() || workspaceId.isNull() || !validName(name) || hardwareAddress.size() > 32 ||
                   addresses.size() > 4096
               ? invalid()
               : success();
}
Status Service::validate() const {
    if (id.isNull() || hostId.isNull() || !validName(name) || listeners.size() > 4096)
        return invalid();
    for (const auto &endpoint : listeners)
        if (!Endpoint::create(endpoint.address, endpoint.port, endpoint.transport))
            return invalid();
    return success();
}
Status FirewallRule::validate() const {
    if (id.isNull() || !validName(name) || nativeId.size() > 1024 || ports.size() > 4096 ||
        peers.size() > 4096 || int(action) < 0 || int(action) > 1 || int(direction) < 0 ||
        int(direction) > 1 || (transport && *transport != Transport::Tcp && *transport != Transport::Udp) ||
        (!transport && !ports.isEmpty()))
        return invalid();
    for (auto port : ports)
        if (!port)
            return invalid();
    return success();
}
Status PortMapping::validate() const {
    return id.isNull() || routerId.isNull() || serviceId.isNull() || ownerId.isNull() || !externalPort ||
                   !internal || !Endpoint::create(internal->address, internal->port, internal->transport)
               ? invalid()
               : success();
}
} // namespace netraxis
