#include "LinuxPlatform.h"
#include "Netlink.h"
#include "platform/base/NativeSupport.h"
#include <linux/if_link.h>
#include <sys/socket.h>
#include <QFile>
#include <QRegularExpression>
namespace netraxis {
Result<QVector<Observation<InterfaceCounters>>> LinuxPlatform::traffic(const TaskContext &context) {
    ifinfomsg request{};
    request.ifi_family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETLINK, NLM_F_DUMP, nativeBytes(request), context);
    QVector<Observation<InterfaceCounters>> result;
    if (messages) {
        for (const auto &message : messages.value()) {
            if (message.type != RTM_NEWLINK)
                continue;
            auto info = nativeValue<ifinfomsg>(message.payload);
            if (!info)
                return Result<QVector<Observation<InterfaceCounters>>>::failure(
                    linuxError(EBADMSG, "Counter link header"));
            auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(ifinfomsg))));
            if (!attrs)
                return Result<QVector<Observation<InterfaceCounters>>>::failure(attrs.error());
            auto stats = nativeValue<rtnl_link_stats64>(netlinkAttributeValue(attrs.value(), IFLA_STATS64));
            if (!stats)
                continue;
            InterfaceCounters value;
            value.nativeInterfaceId = QString::number(info->ifi_index);
            value.receivedBytes = stats->rx_bytes;
            value.transmittedBytes = stats->tx_bytes;
            value.receivedPackets = stats->rx_packets;
            value.transmittedPackets = stats->tx_packets;
            value = counters_.sample(value);
            result.push_back(nativeObservation(value, descriptor(), "traffic/" + value.nativeInterfaceId,
                                               "Linux.rtnetlink.IFLA_STATS64"));
        }
        return Result<QVector<Observation<InterfaceCounters>>>::success(result);
    }
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<InterfaceCounters>>>::failure(ready.error());
    QFile file("/proc/net/dev");
    if (!file.open(QIODevice::ReadOnly))
        return Result<QVector<Observation<InterfaceCounters>>>::failure(messages.error());
    auto bytes = file.read(1024 * 1024 + 1);
    if (bytes.size() > 1024 * 1024)
        return Result<QVector<Observation<InterfaceCounters>>>::failure(
            linuxError(EOVERFLOW, "Interface counter file"));
    for (const auto &line : QString::fromLatin1(bytes).split('\n')) {
        int separator = line.indexOf(':');
        if (separator < 0)
            continue;
        auto name = line.left(separator).trimmed();
        if (name.isEmpty() || name.contains('/'))
            continue;
        auto fields = line.mid(separator + 1).split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        if (fields.size() < 16)
            continue;
        QFile indexFile("/sys/class/net/" + name + "/ifindex");
        if (!indexFile.open(QIODevice::ReadOnly))
            continue;
        bool ok = false;
        auto index = QString::fromLatin1(indexFile.read(32)).trimmed().toUInt(&ok);
        if (!ok || !index)
            continue;
        InterfaceCounters value;
        value.nativeInterfaceId = QString::number(index);
        value.receivedBytes = fields[0].toULongLong(&ok);
        if (!ok)
            continue;
        value.receivedPackets = fields[1].toULongLong(&ok);
        if (!ok)
            continue;
        value.transmittedBytes = fields[8].toULongLong(&ok);
        if (!ok)
            continue;
        value.transmittedPackets = fields[9].toULongLong(&ok);
        if (!ok)
            continue;
        value = counters_.sample(value);
        result.push_back(nativeObservation(value, descriptor(), "traffic/" + value.nativeInterfaceId,
                                           "Linux./proc/net/dev"));
    }
    return Result<QVector<Observation<InterfaceCounters>>>::success(result);
}
} // namespace netraxis
