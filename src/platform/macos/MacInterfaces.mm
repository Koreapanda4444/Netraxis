#include "MacPlatform.h"
#include "MacInterfaces.h"
#include "platform/base/NativeNormalization.h"
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <QHash>
#include <memory>
namespace netraxis {
QString macAddress(const sockaddr *address) {
    if (!address)
        return {};
    char text[INET6_ADDRSTRLEN]{};
    if (address->sa_family == AF_INET && address->sa_len >= sizeof(sockaddr_in)) {
        auto v = reinterpret_cast<const sockaddr_in *>(address);
        if (inet_ntop(AF_INET, &v->sin_addr, text, sizeof(text)))
            return QString::fromLatin1(text);
    } else if (address->sa_family == AF_INET6 && address->sa_len >= sizeof(sockaddr_in6)) {
        auto v = *reinterpret_cast<const sockaddr_in6 *>(address);
        // Darwin may embed an interface index in the second word of scoped addresses.
        if (IN6_IS_ADDR_LINKLOCAL(&v.sin6_addr)) {
            if (!v.sin6_scope_id)
                v.sin6_scope_id = ntohs(v.sin6_addr.__u6_addr.__u6_addr16[1]);
            v.sin6_addr.__u6_addr.__u6_addr16[1] = 0;
        }
        if (inet_ntop(AF_INET6, &v.sin6_addr, text, sizeof(text))) {
            auto result = QString::fromLatin1(text);
            if (v.sin6_scope_id)
                result += "%" + QString::number(v.sin6_scope_id);
            return result;
        }
    }
    return {};
}
int macPrefix(const sockaddr *mask, int family) {
    if (!mask)
        return -1;
    const auto offset =
        family == AF_INET ? offsetof(sockaddr_in, sin_addr) : offsetof(sockaddr_in6, sin6_addr);
    const int count = family == AF_INET ? 4 : 16;
    int prefix = 0;
    bool ended = false;
    for (int i = 0; i < count; ++i) {
        const auto byte =
            offset + i < mask->sa_len ? reinterpret_cast<const unsigned char *>(mask)[offset + i] : 0;
        for (int bit = 7; bit >= 0; --bit) {
            if (byte & (1 << bit)) {
                if (ended)
                    return -1;
                ++prefix;
            } else
                ended = true;
        }
    }
    return prefix;
}
Result<QVector<Observation<NetworkInterface>>> MacPlatform::interfaces(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
    ifaddrs *head = nullptr;
    if (getifaddrs(&head))
        return Result<QVector<Observation<NetworkInterface>>>::failure(macPosixError("getifaddrs", errno));
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> list(head, &freeifaddrs);
    QHash<QString, NativeInterfaceRecord> records;
    for (auto item = head; item; item = item->ifa_next) {
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
        if (!item->ifa_name || !item->ifa_addr)
            continue;
        const auto index = if_nametoindex(item->ifa_name);
        if (!index)
            continue;
        auto &raw = records[QString::number(index)];
        raw.nativeId = QString::number(index);
        raw.name = QString::fromUtf8(item->ifa_name);
        raw.running = (item->ifa_flags & IFF_RUNNING) != 0;
        raw.source = "macOS.getifaddrs";
        if (item->ifa_flags & IFF_LOOPBACK)
            raw.kind = InterfaceKind::Loopback;
        else if (item->ifa_flags & IFF_POINTOPOINT)
            raw.kind = InterfaceKind::Tunnel;
        if (item->ifa_addr->sa_family == AF_LINK) {
            auto link = reinterpret_cast<const sockaddr_dl *>(item->ifa_addr);
            if (link->sdl_alen &&
                offsetof(sockaddr_dl, sdl_data) + link->sdl_nlen + link->sdl_alen <= link->sdl_len)
                raw.hardwareAddress = QString::fromLatin1(QByteArray(LLADDR(link), link->sdl_alen).toHex());
            if (item->ifa_data) {
                auto data = static_cast<const if_data *>(item->ifa_data);
                if (data->ifi_mtu)
                    raw.mtu = data->ifi_mtu;
            }
        } else if (item->ifa_addr->sa_family == AF_INET || item->ifa_addr->sa_family == AF_INET6) {
            auto text = macAddress(item->ifa_addr);
            auto prefix = macPrefix(item->ifa_netmask, item->ifa_addr->sa_family);
            if (!text.isEmpty() && prefix >= 0)
                raw.addresses.push_back({text, prefix, AddressOrigin::Unknown, {}, {}});
        }
    }
    CFHandle<CFArrayRef> native(SCNetworkInterfaceCopyAll());
    if (native)
        for (CFIndex i = 0; i < CFArrayGetCount(native.get()); ++i) {
            auto nic = static_cast<SCNetworkInterfaceRef>(
                const_cast<void *>(CFArrayGetValueAtIndex(native.get(), i)));
            auto bsd = macString(SCNetworkInterfaceGetBSDName(nic));
            auto index = if_nametoindex(bsd.toUtf8().constData());
            auto found = records.find(QString::number(index));
            if (found == records.end())
                continue;
            auto type = SCNetworkInterfaceGetInterfaceType(nic);
            if (type && CFEqual(type, kSCNetworkInterfaceTypeIEEE80211))
                found->kind = InterfaceKind::Wireless;
            else if (type && CFEqual(type, kSCNetworkInterfaceTypeEthernet))
                found->kind = InterfaceKind::Ethernet;
        }
    QVector<Observation<NetworkInterface>> result;
    for (const auto &raw : records) {
        auto normalized =
            NativeNormalization::normalizeInterface(raw, descriptor(), QDateTime::currentDateTimeUtc());
        if (!normalized)
            return Result<QVector<Observation<NetworkInterface>>>::failure(normalized.error());
        result.push_back(std::move(normalized.value().observation));
    }
    if (result.isEmpty())
        return Result<QVector<Observation<NetworkInterface>>>::failure(
            macPosixError("Interface inventory is empty", ENODEV));
    return Result<QVector<Observation<NetworkInterface>>>::success(result);
}
} // namespace netraxis
