#include "LinuxPlatform.h"
#include "Netlink.h"
#include "LinuxAddresses.h"
#include "LinuxBus.h"
#include "platform/base/NativeNormalization.h"
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/if_link.h>
#include <QDir>
namespace netraxis {
FeatureState LinuxPlatform::featureState(PlatformFeature feature) const {
    if (feature == PlatformFeature::Interfaces || feature == PlatformFeature::Addresses ||
        feature == PlatformFeature::Routes || feature == PlatformFeature::Neighbors ||
        feature == PlatformFeature::Events || feature == PlatformFeature::Resolvers ||
        feature == PlatformFeature::WiFi || feature == PlatformFeature::Sockets ||
        feature == PlatformFeature::Processes || feature == PlatformFeature::Traffic)
        return {Availability::ReadOnly, Verification::Unverified, "Available through Linux rtnetlink."};
    if (feature == PlatformFeature::FirewallWrite)
        return {Availability::RequiresElevation, Verification::Unverified,
                "Only approved Netraxis-owned nftables tables can be replaced; the kernel applies each "
                "bounded batch atomically."};
    if (feature == PlatformFeature::Firewall)
        return {Availability::RequiresElevation, Verification::Unverified,
                "nftables rule and chain inventory requires CAP_NET_ADMIN in the current network namespace."};
    if (feature == PlatformFeature::AddressWrite || feature == PlatformFeature::RouteWrite)
        return {Availability::RequiresElevation, Verification::Unverified,
                "Approved active kernel changes are limited to unmanaged interfaces and restorable static "
                "state."};
    if (feature == PlatformFeature::ResolverWrite)
        return {linuxServicePresent("org.freedesktop.NetworkManager") ? Availability::RequiresElevation
                                                                      : Availability::Unsupported,
                Verification::Unverified,
                "Approved active IPv4 DNS changes require NetworkManager 1.42+ and preserve other connection "
                "settings."};
    return PortableNetworkPlatform::featureState(feature);
}
Result<QVector<Observation<NetworkInterface>>> LinuxPlatform::interfaces(const TaskContext &context) {
    ifinfomsg request{};
    request.ifi_family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETLINK, NLM_F_DUMP, nativeBytes(request), context);
    if (!messages)
        return Result<QVector<Observation<NetworkInterface>>>::failure(messages.error());
    auto addresses = linuxAddresses(context);
    if (!addresses)
        return Result<QVector<Observation<NetworkInterface>>>::failure(addresses.error());
    QVector<Observation<NetworkInterface>> result;
    for (const auto &message : messages.value()) {
        if (message.type != RTM_NEWLINK)
            continue;
        auto info = nativeValue<ifinfomsg>(message.payload);
        if (!info)
            return Result<QVector<Observation<NetworkInterface>>>::failure(
                linuxError(EBADMSG, "Link header"));
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(ifinfomsg))));
        if (!attrs)
            return Result<QVector<Observation<NetworkInterface>>>::failure(attrs.error());
        NativeInterfaceRecord raw;
        raw.nativeId = QString::number(info->ifi_index);
        raw.name = QString::fromUtf8(netlinkAttributeValue(attrs.value(), IFLA_IFNAME).split('\0').value(0));
        raw.hardwareAddress = QString::fromLatin1(netlinkAttributeValue(attrs.value(), IFLA_ADDRESS).toHex());
        raw.source = "Linux.rtnetlink.RTM_GETLINK";
        raw.running = (info->ifi_flags & IFF_RUNNING) != 0;
        auto mtu = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), IFLA_MTU));
        if (mtu)
            raw.mtu = *mtu;
        if (info->ifi_type == ARPHRD_LOOPBACK)
            raw.kind = InterfaceKind::Loopback;
        else if (QDir("/sys/class/net/" + raw.name + "/wireless").exists())
            raw.kind = InterfaceKind::Wireless;
        else if (info->ifi_type == ARPHRD_TUNNEL || info->ifi_type == ARPHRD_TUNNEL6 ||
                 info->ifi_type == ARPHRD_PPP)
            raw.kind = InterfaceKind::Tunnel;
        else if (info->ifi_type == ARPHRD_ETHER)
            raw.kind = InterfaceKind::Ethernet;
        auto linkInfo = netlinkAttributes(netlinkAttributeValue(attrs.value(), IFLA_LINKINFO));
        if (linkInfo) {
            auto kind = netlinkAttributeValue(linkInfo.value(), IFLA_INFO_KIND).split('\0').value(0);
            if (kind == "tun" || kind == "wireguard" || kind == "gre" || kind == "ip6gre")
                raw.kind = InterfaceKind::Tunnel;
            else if (!kind.isEmpty())
                raw.kind = InterfaceKind::Virtual;
        }
        for (const auto &address : addresses.value())
            if (address.index == info->ifi_index)
                raw.addresses.push_back(address.value);
        auto normalized =
            NativeNormalization::normalizeInterface(raw, descriptor(), QDateTime::currentDateTimeUtc());
        if (!normalized)
            return Result<QVector<Observation<NetworkInterface>>>::failure(normalized.error());
        result.push_back(std::move(normalized.value().observation));
    }
    return Result<QVector<Observation<NetworkInterface>>>::success(result);
}
} // namespace netraxis
