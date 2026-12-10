#include "LinuxPlatform.h"
#include "LinuxAddresses.h"
#include "platform/base/NativeSupport.h"
#include <linux/neighbour.h>
#include <sys/socket.h>
namespace netraxis {
Result<QVector<Observation<NeighborRecord>>> LinuxPlatform::neighbors(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<NeighborRecord>>>::failure(nics.error());
    QHash<int, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId.toInt(), nic.value.id);
    ndmsg request{};
    request.ndm_family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETNEIGH, NLM_F_DUMP, nativeBytes(request), context);
    if (!messages)
        return Result<QVector<Observation<NeighborRecord>>>::failure(messages.error());
    QVector<Observation<NeighborRecord>> result;
    for (const auto &message : messages.value()) {
        if (message.type != RTM_NEWNEIGH)
            continue;
        auto info = nativeValue<ndmsg>(message.payload);
        if (!info)
            return Result<QVector<Observation<NeighborRecord>>>::failure(
                linuxError(EBADMSG, "Neighbor header"));
        if ((info->ndm_family != AF_INET && info->ndm_family != AF_INET6) || !ids.contains(info->ndm_ifindex))
            continue;
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(ndmsg))));
        if (!attrs)
            return Result<QVector<Observation<NeighborRecord>>>::failure(attrs.error());
        auto address =
            linuxIp(info->ndm_family, netlinkAttributeValue(attrs.value(), NDA_DST), info->ndm_ifindex);
        if (!address)
            return Result<QVector<Observation<NeighborRecord>>>::failure(address.error());
        NeighborRecord value;
        value.interfaceId = ids.value(info->ndm_ifindex);
        value.nativeInterfaceId = QString::number(info->ndm_ifindex);
        value.address = address.value();
        value.hardwareAddress = netlinkAttributeValue(attrs.value(), NDA_LLADDR);
        value.router = (info->ndm_flags & NTF_ROUTER) != 0;
        QStringList states;
        for (auto pair :
             {qMakePair(int(NUD_INCOMPLETE), QString("incomplete")),
              qMakePair(int(NUD_REACHABLE), QString("reachable")),
              qMakePair(int(NUD_STALE), QString("stale")), qMakePair(int(NUD_DELAY), QString("delay")),
              qMakePair(int(NUD_PROBE), QString("probe")), qMakePair(int(NUD_FAILED), QString("failed")),
              qMakePair(int(NUD_NOARP), QString("noarp")),
              qMakePair(int(NUD_PERMANENT), QString("permanent"))})
            if (info->ndm_state & pair.first)
                states.push_back(pair.second);
        value.state = states.isEmpty() ? "none" : states.join('|');
        result.push_back(nativeObservation(
            value, descriptor(), "neighbor/" + value.nativeInterfaceId + "/" + address.value().text(),
            "Linux.rtnetlink.RTM_GETNEIGH"));
    }
    return Result<QVector<Observation<NeighborRecord>>>::success(result);
}
} // namespace netraxis
