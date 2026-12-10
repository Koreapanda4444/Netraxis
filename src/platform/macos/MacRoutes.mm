#include "MacPlatform.h"
#include "MacInterfaces.h"
#include "MacServices.h"
#include <sys/sysctl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <QHash>
#include <array>
#include <cstring>
namespace netraxis {
Result<QVector<Observation<Route>>> MacPlatform::routes(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<Route>>>::failure(nics.error());
    QHash<unsigned, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId.toUInt(), nic.value.id);
    auto dump = macSysctl({CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_DUMP, 0}, context);
    if (!dump)
        return Result<QVector<Observation<Route>>>::failure(dump.error());
    QVector<Observation<Route>> result;
    qsizetype offset = 0;
    while (offset < dump.value().size()) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<Route>>>::failure(ready.error());
        if (dump.value().size() - offset < qsizetype(sizeof(rt_msghdr)))
            return Result<QVector<Observation<Route>>>::failure(
                macPosixError("Truncated route header", EBADMSG));
        rt_msghdr header{};
        memcpy(&header, dump.value().constData() + offset, sizeof(header));
        if (header.rtm_msglen < sizeof(header) || header.rtm_msglen > dump.value().size() - offset)
            return Result<QVector<Observation<Route>>>::failure(
                macPosixError("Invalid route length", EBADMSG));
        if (header.rtm_version != RTM_VERSION || !(header.rtm_flags & RTF_UP) ||
            !ids.contains(header.rtm_index)) {
            offset += header.rtm_msglen;
            continue;
        }
        std::array<sockaddr_storage, RTAX_MAX> values{};
        std::array<bool, RTAX_MAX> present{};
        qsizetype cursor = offset + sizeof(header), end = offset + header.rtm_msglen;
        for (int i = 0; i < RTAX_MAX; ++i)
            if (header.rtm_addrs & (1 << i)) {
                if (end - cursor < 2)
                    return Result<QVector<Observation<Route>>>::failure(
                        macPosixError("Truncated route address", EBADMSG));
                auto address = reinterpret_cast<const sockaddr *>(dump.value().constData() + cursor);
                const qsizetype bytes =
                    address->sa_len ? ((address->sa_len + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1))
                                    : sizeof(uint32_t);
                if (bytes > end - cursor || address->sa_len > sizeof(sockaddr_storage))
                    return Result<QVector<Observation<Route>>>::failure(
                        macPosixError("Invalid route address length", EBADMSG));
                memcpy(&values[i], address, address->sa_len);
                present[i] = true;
                cursor += bytes;
            }
        offset = end;
        if (!present[RTAX_DST])
            continue;
        auto destination = reinterpret_cast<const sockaddr *>(&values[RTAX_DST]);
        const auto family = destination->sa_family;
        if (family != AF_INET && family != AF_INET6)
            continue;
        auto address = macAddress(destination);
        if (address.contains('%'))
            address = address.section('%', 0, 0);
        if (address.isEmpty())
            continue;
        int prefix = header.rtm_flags & RTF_HOST ? (family == AF_INET ? 32 : 128) : 0;
        if (present[RTAX_NETMASK])
            prefix = macPrefix(reinterpret_cast<const sockaddr *>(&values[RTAX_NETMASK]), family);
        if (prefix < 0)
            return Result<QVector<Observation<Route>>>::failure(
                macPosixError("Noncontiguous route mask", EBADMSG));
        auto subnet = IpSubnet::parse(address + "/" + QString::number(prefix));
        if (!subnet)
            return Result<QVector<Observation<Route>>>::failure(subnet.error());
        Route value;
        value.interfaceId = ids.value(header.rtm_index);
        value.destination = subnet.value();
        value.nativeTable = family == AF_INET ? "main/IPv4" : "main/IPv6";
        if (present[RTAX_GATEWAY]) {
            auto gateway = macAddress(reinterpret_cast<const sockaddr *>(&values[RTAX_GATEWAY]));
            if (!gateway.isEmpty()) {
                auto ip = IpAddress::parse(gateway);
                if (!ip)
                    return Result<QVector<Observation<Route>>>::failure(ip.error());
                value.gateway = ip.value();
            }
        }
        value.id = nativeIdentity(descriptor(), "route/" + QString::number(header.rtm_index) + "/" +
                                                    subnet.value().text() + "/" +
                                                    (value.gateway ? value.gateway->text() : QString()));
        auto valid = value.validate();
        if (!valid)
            return Result<QVector<Observation<Route>>>::failure(valid.error());
        auto observation =
            nativeObservation(value, descriptor(), value.id.toString(), "macOS.sysctl.NET_RT_DUMP");
        observation.evidence.subjectId = value.id;
        result.push_back(observation);
    }
    return Result<QVector<Observation<Route>>>::success(result);
}
} // namespace netraxis
