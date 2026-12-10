#include "ConfigurationModels.h"
#include "Identity.h"
#include <QRegularExpression>
namespace netraxis {
namespace {
Status invalid() {
    return Status::failure(
        {ErrorCode::InvalidInput, "Invalid DNS, DHCP, Wi-Fi or VPN data.", false, "domain"});
}
} // namespace
Status ResolverConfiguration::validate() const {
    if (interfaceId.isNull() || int(source) < 0 || int(source) > int(ConfigurationSource::Device) ||
        searchDomains.size() > 256)
        return invalid();
    if ((servers.configured && servers.configured->size() > 64) ||
        (servers.observed && servers.observed->size() > 64))
        return invalid();
    static QRegularExpression label("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$");
    for (auto domain : searchDomains) {
        if (domain.endsWith('.'))
            domain.chop(1);
        if (domain.isEmpty() || domain.size() > 253)
            return invalid();
        for (const auto &part : domain.split('.'))
            if (!label.match(part).hasMatch())
                return invalid();
    }
    return success();
}
Status DhcpLease::validate() const {
    return interfaceId.isNull() || (server && address && server->isV4() != address->isV4()) ||
                   (acquiredAt.isValid() && expiresAt.isValid() && acquiredAt > expiresAt)
               ? invalid()
               : success();
}
Status WiFiState::validate() const {
    return interfaceId.isNull() || ssid.size() > 32 || (!bssid.isEmpty() && bssid.size() != 6) ||
                   (signalDbm && (*signalDbm > 0 || *signalDbm < -200)) ||
                   (frequencyMHz && (*frequencyMHz < 100 || *frequencyMHz > 100000))
               ? invalid()
               : success();
}
Status VpnLink::validate() const {
    if (id.isNull() || interfaceId.isNull() || !validName(name) || provider.size() > 256)
        return invalid();
    for (const auto *list : {&routedPrefixes.configured, &routedPrefixes.observed})
        if (*list) {
            if ((*list)->size() > 4096)
                return invalid();
            for (const auto &cidr : **list)
                if (!IpSubnet::parse(cidr))
                    return invalid();
        }
    return success();
}
} // namespace netraxis
