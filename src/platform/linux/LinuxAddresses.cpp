#include "LinuxAddresses.h"
#include <linux/if_addr.h>
#include <arpa/inet.h>
namespace netraxis {
Result<IpAddress> linuxIp(int family, const QByteArray &bytes, int index) {
    if (family == AF_INET && bytes.size() == 4) {
        quint32 address = 0;
        memcpy(&address, bytes.constData(), 4);
        return IpAddress::parse(QHostAddress(ntohl(address)).toString());
    }
    if (family == AF_INET6 && bytes.size() == 16) {
        Q_IPV6ADDR address;
        memcpy(address.c, bytes.constData(), 16);
        QHostAddress host(address);
        if (host.isLinkLocal() && index > 0)
            host.setScopeId(QString::number(index));
        return IpAddress::parse(host.toString());
    }
    return Result<IpAddress>::failure(linuxError(EBADMSG, "Native address bytes"));
}
QByteArray linuxAddressBytes(const IpAddress &address) {
    if (address.isV4()) {
        auto value = htonl(address.native().toIPv4Address());
        return nativeBytes(value);
    }
    const auto bytes = address.native().toIPv6Address();
    return QByteArray(reinterpret_cast<const char *>(bytes.c), 16);
}
Result<QVector<LinuxAddress>> linuxAddresses(const TaskContext &context) {
    ifaddrmsg request{};
    request.ifa_family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETADDR, NLM_F_DUMP, nativeBytes(request), context);
    if (!messages)
        return Result<QVector<LinuxAddress>>::failure(messages.error());
    QVector<LinuxAddress> result;
    const auto now = QDateTime::currentDateTimeUtc();
    for (const auto &message : messages.value()) {
        if (message.type != RTM_NEWADDR)
            continue;
        auto info = nativeValue<ifaddrmsg>(message.payload);
        if (!info)
            return Result<QVector<LinuxAddress>>::failure(linuxError(EBADMSG, "Address header"));
        if (info->ifa_family != AF_INET && info->ifa_family != AF_INET6)
            continue;
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(ifaddrmsg))));
        if (!attrs)
            return Result<QVector<LinuxAddress>>::failure(attrs.error());
        auto raw = netlinkAttributeValue(attrs.value(), IFA_LOCAL);
        if (raw.isEmpty())
            raw = netlinkAttributeValue(attrs.value(), IFA_ADDRESS);
        auto address = linuxIp(info->ifa_family, raw, int(info->ifa_index));
        if (!address)
            return Result<QVector<LinuxAddress>>::failure(address.error());
        LinuxAddress value;
        value.index = int(info->ifa_index);
        value.scope = info->ifa_scope;
        value.flags =
            nativeValue<quint32>(netlinkAttributeValue(attrs.value(), IFA_FLAGS)).value_or(info->ifa_flags);
        value.nativeMessage = message.payload;
        value.value.address = address.value().text();
        value.value.prefix = info->ifa_prefixlen;
        auto cache = nativeValue<ifa_cacheinfo>(netlinkAttributeValue(attrs.value(), IFA_CACHEINFO));
        if (cache) {
            if (cache->ifa_prefered != 0xffffffffu)
                value.value.preferredUntil = now.addSecs(cache->ifa_prefered);
            if (cache->ifa_valid != 0xffffffffu)
                value.value.validUntil = now.addSecs(cache->ifa_valid);
        }
        result.push_back(value);
    }
    return Result<QVector<LinuxAddress>>::success(result);
}
} // namespace netraxis
