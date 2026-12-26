#include "LinuxPlatform.h"
#include "LinuxAddresses.h"
#include "platform/base/NativeSupport.h"
#include <linux/fib_rules.h>
#include <sys/socket.h>
#include <array>
namespace netraxis {
Result<QVector<Observation<Route>>> LinuxPlatform::routes(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<Route>>>::failure(nics.error());
    QHash<int, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId.toInt(), nic.value.id);
    rtmsg request{};
    request.rtm_family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETROUTE, NLM_F_DUMP, nativeBytes(request), context);
    if (!messages)
        return Result<QVector<Observation<Route>>>::failure(messages.error());
    QVector<Observation<Route>> result;
    for (const auto &message : messages.value()) {
        if (message.type != RTM_NEWROUTE)
            continue;
        auto info = nativeValue<rtmsg>(message.payload);
        if (!info)
            return Result<QVector<Observation<Route>>>::failure(linuxError(EBADMSG, "Route header"));
        if ((info->rtm_family != AF_INET && info->rtm_family != AF_INET6) || info->rtm_type != RTN_UNICAST)
            continue;
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(rtmsg))));
        if (!attrs)
            return Result<QVector<Observation<Route>>>::failure(attrs.error());
        auto raw = netlinkAttributeValue(attrs.value(), RTA_DST);
        if (raw.isEmpty())
            raw = QByteArray(info->rtm_family == AF_INET ? 4 : 16, '\0');
        auto address = linuxIp(info->rtm_family, raw);
        if (!address)
            return Result<QVector<Observation<Route>>>::failure(address.error());
        auto prefix = IpSubnet::parse(address.value().text() + "/" + QString::number(info->rtm_dst_len));
        if (!prefix)
            return Result<QVector<Observation<Route>>>::failure(prefix.error());
        auto table =
            nativeValue<quint32>(netlinkAttributeValue(attrs.value(), RTA_TABLE)).value_or(info->rtm_table);
        auto metric = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), RTA_PRIORITY));
        auto append = [&](int index, const QByteArray &nextHop) -> Status {
            if (!ids.contains(index))
                return success();
            Route value;
            value.interfaceId = ids.value(index);
            value.destination = prefix.value();
            value.metric = metric;
            value.nativeTable = QString::number(table);
            if (!nextHop.isEmpty()) {
                auto gateway = linuxIp(info->rtm_family, nextHop, index);
                if (!gateway)
                    return Status::failure(gateway.error());
                value.gateway = gateway.value();
            }
            value.id =
                nativeIdentity(descriptor(), "route/" + QString::number(index) + "/" + value.nativeTable +
                                                 "/" + prefix.value().text() + "/" +
                                                 (value.gateway ? value.gateway->text() : QString()));
            auto valid = value.validate();
            if (!valid)
                return valid;
            auto observation = nativeObservation(value, descriptor(), "route/" + value.id.toString(),
                                                 "Linux.rtnetlink.RTM_GETROUTE");
            observation.evidence.subjectId = value.id;
            result.push_back(observation);
            return success();
        };
        auto multipath = netlinkAttributeValue(attrs.value(), RTA_MULTIPATH);
        if (!multipath.isEmpty()) {
            qsizetype offset = 0;
            while (offset < multipath.size()) {
                auto hop = nativeValue<rtnexthop>(multipath.mid(offset));
                if (!hop || hop->rtnh_len < sizeof(rtnexthop) || hop->rtnh_len > multipath.size() - offset)
                    return Result<QVector<Observation<Route>>>::failure(
                        linuxError(EBADMSG, "Route next hop"));
                auto nested = netlinkAttributes(
                    multipath.mid(offset + sizeof(rtnexthop), hop->rtnh_len - sizeof(rtnexthop)));
                if (!nested)
                    return Result<QVector<Observation<Route>>>::failure(nested.error());
                auto added = append(hop->rtnh_ifindex, netlinkAttributeValue(nested.value(), RTA_GATEWAY));
                if (!added)
                    return Result<QVector<Observation<Route>>>::failure(added.error());
                offset += RTNH_ALIGN(hop->rtnh_len);
            }
        } else {
            auto added =
                append(int(nativeValue<quint32>(netlinkAttributeValue(attrs.value(), RTA_OIF)).value_or(0)),
                       netlinkAttributeValue(attrs.value(), RTA_GATEWAY));
            if (!added)
                return Result<QVector<Observation<Route>>>::failure(added.error());
        }
    }
    return Result<QVector<Observation<Route>>>::success(result);
}
Result<QVector<Observation<RoutingRule>>> LinuxPlatform::routingRules(const TaskContext &context) {
    fib_rule_hdr request{};
    request.family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETRULE, NLM_F_DUMP, nativeBytes(request), context);
    if (!messages)
        return Result<QVector<Observation<RoutingRule>>>::failure(messages.error());
    QVector<Observation<RoutingRule>> result;
    for (const auto &message : messages.value()) {
        if (message.type != RTM_NEWRULE)
            continue;
        auto info = nativeValue<fib_rule_hdr>(message.payload);
        if (!info)
            return Result<QVector<Observation<RoutingRule>>>::failure(
                linuxError(EBADMSG, "Routing rule header"));
        if (info->family != AF_INET && info->family != AF_INET6)
            continue;
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(fib_rule_hdr))));
        if (!attrs)
            return Result<QVector<Observation<RoutingRule>>>::failure(attrs.error());
        RoutingRule value;
        value.family = info->family == AF_INET ? 4 : 6;
        value.priority = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), FRA_PRIORITY)).value_or(0);
        value.table =
            nativeValue<quint32>(netlinkAttributeValue(attrs.value(), FRA_TABLE)).value_or(info->table);
        value.action = QString::number(info->action);
        const std::array<QPair<quint16, QString *>, 2> fields{
            {{quint16(FRA_SRC), &value.source}, {quint16(FRA_DST), &value.destination}}};
        for (const auto &pair : fields) {
            auto raw = netlinkAttributeValue(attrs.value(), pair.first);
            if (raw.isEmpty())
                raw = QByteArray(info->family == AF_INET ? 4 : 16, '\0');
            auto address = linuxIp(info->family, raw);
            if (!address)
                return Result<QVector<Observation<RoutingRule>>>::failure(address.error());
            *pair.second = address.value().text() + "/" +
                           QString::number(pair.first == FRA_SRC ? info->src_len : info->dst_len);
        }
        for (auto pair : {qMakePair(quint16(FRA_IIFNAME), QString("input_interface")),
                          qMakePair(quint16(FRA_OIFNAME), QString("output_interface"))}) {
            auto raw = netlinkAttributeValue(attrs.value(), pair.first);
            if (!raw.isEmpty())
                value.selectors.insert(pair.second, QString::fromUtf8(raw.split('\0').value(0)));
        }
        for (auto pair : {qMakePair(quint16(FRA_FWMARK), QString("fwmark")),
                          qMakePair(quint16(FRA_FWMASK), QString("fwmask"))}) {
            auto v = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), pair.first));
            if (v)
                value.selectors.insert(pair.second, double(*v));
        }
        if (info->flags)
            value.selectors.insert("native_flags", double(info->flags));
        if (info->tos)
            value.selectors.insert("type_of_service", int(info->tos));
        for (const auto &attribute : attrs.value()) {
            const auto type = attribute.type;
            if (type == FRA_SRC || type == FRA_DST || type == FRA_PRIORITY || type == FRA_TABLE ||
                type == FRA_IIFNAME || type == FRA_OIFNAME || type == FRA_FWMARK || type == FRA_FWMASK ||
                type == FRA_PROTOCOL || type == FRA_PAD)
                continue;
            if ((type == FRA_SUPPRESS_PREFIXLEN || type == FRA_SUPPRESS_IFGROUP) &&
                nativeValue<quint32>(attribute.value).value_or(0) == 0xffffffffu)
                continue;
            value.selectors.insert("unparsed_selector_" + QString::number(type), true);
        }
        result.push_back(nativeObservation(value, descriptor(),
                                           "routing-rule/" + QString::number(result.size()),
                                           "Linux.rtnetlink.RTM_GETRULE"));
    }
    return Result<QVector<Observation<RoutingRule>>>::success(result);
}
} // namespace netraxis
