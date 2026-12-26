#include "NatTopology.h"
namespace netraxis {
AddressClass classifyAddress(const IpAddress &ip) {
    auto in = [&](const char *cidr) {
        auto subnet = IpSubnet::parse(cidr);
        return subnet && subnet.value().contains(ip);
    };
    // IANA special-purpose registries; conservative candidates are never a reachability proof.
    if (ip.isV4()) {
        if (in("10.0.0.0/8") || in("172.16.0.0/12") || in("192.168.0.0/16"))
            return AddressClass::Private;
        if (in("100.64.0.0/10"))
            return AddressClass::Shared;
        for (const char *cidr :
             {"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
              "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"})
            if (in(cidr))
                return AddressClass::Special;
    } else {
        if (in("fc00::/7"))
            return AddressClass::Private;
        if (!in("2000::/3") || in("2001::/23") || in("2001:db8::/32") || in("2002::/16") || in("3fff::/20"))
            return AddressClass::Special;
    }
    return AddressClass::PublicCandidate;
}
QVector<NatBoundary> natBoundaries(const QVector<RouterTopologyFacts> &facts) {
    QVector<NatBoundary> out;
    for (const auto &f : facts)
        if (f.validate())
            for (const auto &w : f.uplinks) {
                auto outside = IpAddress::parse(w.address.address);
                if (!outside || !outside.value().isV4())
                    continue;
                for (const auto &lan : f.lan) {
                    auto inside = IpAddress::parse(lan.address);
                    if (!inside || !inside.value().isV4())
                        continue;
                    NatBoundary n;
                    n.routerId = f.routerId;
                    n.interfaceName = w.interfaceName;
                    n.insideAddress = lan.address;
                    n.outsideAddress = w.address.address;
                    n.configuredMasquerade = w.masquerade;
                    n.evidence = f.evidence;
                    n.basis = w.masquerade.has_value() ? TopologyBasis::Configured : TopologyBasis::Inferred;
                    n.reason = w.masquerade == true
                                   ? "Device reports IPv4 masquerading configured on this uplink; "
                                     "translation of a particular flow is unmeasured."
                               : w.masquerade == false ? "Device reports masquerading disabled on this "
                                                         "uplink; other translation mechanisms are unknown."
                                                       : "Distinct LAN/WAN addresses suggest a routing "
                                                         "boundary; NAT configuration is unknown.";
                    out << n;
                }
            }
    return out;
}
} // namespace netraxis
