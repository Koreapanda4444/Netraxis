#include "MacPlatform.h"
#include "MacInterfaces.h"
#include "MacServices.h"
#include <sys/sysctl.h>
#include <net/route.h>
#include <net/if_dl.h>
#include <QHash>
#include <array>
#include <cstring>
namespace netraxis {
Result<QVector<Observation<NeighborRecord>>> MacPlatform::neighbors(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<NeighborRecord>>>::failure(nics.error());
    QHash<unsigned, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId.toUInt(), nic.value.id);
    auto dump = macSysctl({CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_FLAGS, RTF_LLINFO}, context);
    if (!dump)
        return Result<QVector<Observation<NeighborRecord>>>::failure(dump.error());
    QVector<Observation<NeighborRecord>> result;
    qsizetype offset = 0;
    while (offset < dump.value().size()) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<NeighborRecord>>>::failure(ready.error());
        if (dump.value().size() - offset < qsizetype(sizeof(rt_msghdr)))
            return Result<QVector<Observation<NeighborRecord>>>::failure(
                macPosixError("Truncated neighbor header", EBADMSG));
        rt_msghdr header{};
        memcpy(&header, dump.value().constData() + offset, sizeof(header));
        if (header.rtm_msglen < sizeof(header) || header.rtm_msglen > dump.value().size() - offset)
            return Result<QVector<Observation<NeighborRecord>>>::failure(
                macPosixError("Invalid neighbor message length", EBADMSG));
        qsizetype end = offset + header.rtm_msglen, cursor = offset + sizeof(header);
        offset = end;
        if (header.rtm_version != RTM_VERSION || !ids.contains(header.rtm_index))
            continue;
        std::array<sockaddr_storage, RTAX_MAX> values{};
        std::array<bool, RTAX_MAX> present{};
        for (int i = 0; i < RTAX_MAX; ++i)
            if (header.rtm_addrs & (1 << i)) {
                if (end - cursor < 2)
                    return Result<QVector<Observation<NeighborRecord>>>::failure(
                        macPosixError("Truncated neighbor address", EBADMSG));
                auto address = reinterpret_cast<const sockaddr *>(dump.value().constData() + cursor);
                auto bytes = address->sa_len
                                 ? ((address->sa_len + sizeof(uint32_t) - 1) & ~(sizeof(uint32_t) - 1))
                                 : sizeof(uint32_t);
                if (bytes > size_t(end - cursor) || address->sa_len > sizeof(sockaddr_storage))
                    return Result<QVector<Observation<NeighborRecord>>>::failure(
                        macPosixError("Invalid neighbor address length", EBADMSG));
                memcpy(&values[i], address, address->sa_len);
                present[i] = true;
                cursor += bytes;
            }
        if (!present[RTAX_DST] || !present[RTAX_GATEWAY])
            continue;
        auto text = macAddress(reinterpret_cast<const sockaddr *>(&values[RTAX_DST]));
        if (text.isEmpty())
            continue;
        auto parsed = IpAddress::parse(text);
        if (!parsed)
            continue;
        auto gateway = reinterpret_cast<const sockaddr *>(&values[RTAX_GATEWAY]);
        if (gateway->sa_family != AF_LINK || gateway->sa_len < offsetof(sockaddr_dl, sdl_data))
            continue;
        auto link = reinterpret_cast<const sockaddr_dl *>(gateway);
        if (offsetof(sockaddr_dl, sdl_data) + link->sdl_nlen + link->sdl_alen > link->sdl_len)
            return Result<QVector<Observation<NeighborRecord>>>::failure(
                macPosixError("Invalid neighbor link address", EBADMSG));
        NeighborRecord value;
        value.interfaceId = ids.value(header.rtm_index);
        value.nativeInterfaceId = QString::number(header.rtm_index);
        value.address = parsed.value();
        value.state = "cached";
        std::optional<ErrorCode> partial;
        if (link->sdl_alen) {
            value.hardwareAddress = QByteArray(LLADDR(link), link->sdl_alen);
            if (value.hardwareAddress == QByteArray(link->sdl_alen, '\0'))
                value.hardwareAddress.clear();
        }
        if (value.hardwareAddress.isEmpty())
            partial = ErrorCode::PermissionDenied;
        result.push_back(nativeObservation(value, descriptor(),
                                           "neighbor/" + value.nativeInterfaceId + "/" + text,
                                           "macOS.sysctl.NET_RT_FLAGS", partial));
        if (result.size() > 65536)
            return Result<QVector<Observation<NeighborRecord>>>::failure(
                macPosixError("Neighbor inventory limit", EOVERFLOW));
    }
    return Result<QVector<Observation<NeighborRecord>>>::success(result);
}
} // namespace netraxis
