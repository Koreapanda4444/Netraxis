#include "MacPlatform.h"
#include "MacServices.h"
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/route.h>
#include <cstring>
namespace netraxis {
Result<QVector<Observation<InterfaceCounters>>> MacPlatform::traffic(const TaskContext &context) {
    auto dump = macSysctl({CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_IFLIST2, 0}, context);
    if (!dump)
        return Result<QVector<Observation<InterfaceCounters>>>::failure(dump.error());
    QVector<Observation<InterfaceCounters>> result;
    qsizetype offset = 0;
    while (offset < dump.value().size()) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<InterfaceCounters>>>::failure(ready.error());
        if (dump.value().size() - offset < 4)
            return Result<QVector<Observation<InterfaceCounters>>>::failure(
                macPosixError("Truncated interface counter header", EBADMSG));
        quint16 length = 0;
        memcpy(&length, dump.value().constData() + offset, 2);
        auto type = quint8(dump.value()[offset + 3]);
        if (length < 4 || length > dump.value().size() - offset)
            return Result<QVector<Observation<InterfaceCounters>>>::failure(
                macPosixError("Invalid interface counter length", EBADMSG));
        if (type == RTM_IFINFO2) {
            if (length < sizeof(if_msghdr2))
                return Result<QVector<Observation<InterfaceCounters>>>::failure(
                    macPosixError("Truncated 64-bit counters", EBADMSG));
            if_msghdr2 info{};
            memcpy(&info, dump.value().constData() + offset, sizeof(info));
            InterfaceCounters value;
            value.nativeInterfaceId = QString::number(info.ifm_index);
            value.receivedBytes = info.ifm_data.ifi_ibytes;
            value.transmittedBytes = info.ifm_data.ifi_obytes;
            value.receivedPackets = info.ifm_data.ifi_ipackets;
            value.transmittedPackets = info.ifm_data.ifi_opackets;
            result.push_back(nativeObservation(counters_.sample(value), descriptor(),
                                               "traffic/" + value.nativeInterfaceId,
                                               "macOS.sysctl.NET_RT_IFLIST2"));
        }
        offset += length;
    }
    return Result<QVector<Observation<InterfaceCounters>>>::success(result);
}
} // namespace netraxis
