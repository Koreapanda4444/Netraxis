#include "LinuxChanges.h"
#include "platform/base/NativeSupport.h"
#include <sys/socket.h>
#include "platform/base/PrivilegeBroker.h"
#include <linux/if_addr.h>
#include <QSet>
namespace netraxis {
namespace {
Result<NetworkInterface> unmanagedInterface(LinuxPlatform &platform, const QString &id,
                                            const TaskContext &context) {
    auto owners = platform.ownership(context);
    if (!owners)
        return Result<NetworkInterface>::failure(owners.error());
    bool unmanaged = false;
    for (const auto &owner : owners.value())
        if (owner.nativeInterfaceId == id) {
            if (owner.managed)
                return Result<NetworkInterface>::failure({ErrorCode::Conflict,
                                                          "This interface is controlled by " + owner.manager +
                                                              ". Direct kernel changes are blocked.",
                                                          false, "linux_changes"});
            unmanaged = true;
        }
    if (!unmanaged)
        return Result<NetworkInterface>::failure(linuxError(ENODEV, "Configuration owner"));
    auto nics = platform.interfaces(context);
    if (!nics)
        return Result<NetworkInterface>::failure(nics.error());
    for (const auto &nic : nics.value())
        if (nic.value.nativeId == id) {
            if (nic.value.kind == InterfaceKind::Loopback)
                return Result<NetworkInterface>::failure(
                    {ErrorCode::Unsupported, "Loopback changes are not supported.", false, "linux_changes"});
            return Result<NetworkInterface>::success(nic.value);
        }
    return Result<NetworkInterface>::failure(linuxError(ENODEV, "Configuration interface"));
}
QString addressKey(const NativeAddressRecord &v) { return v.address + "/" + QString::number(v.prefix); }
Result<QVector<LinuxAddress>> staticAddresses(int index, const TaskContext &context) {
    auto all = linuxAddresses(context);
    if (!all)
        return all;
    QVector<LinuxAddress> result;
    for (const auto &a : all.value())
        if (a.index == index && a.scope == RT_SCOPE_UNIVERSE && (a.flags & IFA_F_PERMANENT)) {
            if (a.value.preferredUntil.isValid() || a.value.validUntil.isValid())
                return Result<QVector<LinuxAddress>>::failure(
                    {ErrorCode::Unsupported,
                     "Finite-lifetime kernel addresses are not replaceable by this editor.", false,
                     "linux_changes"});
            result.push_back(a);
        }
    return Result<QVector<LinuxAddress>>::success(result);
}
QByteArray addressMessage(int index, const NativeAddressRecord &value) {
    auto address = IpAddress::parse(value.address).value();
    ifaddrmsg header{};
    header.ifa_family = address.isV4() ? AF_INET : AF_INET6;
    header.ifa_prefixlen = quint8(value.prefix);
    header.ifa_index = quint32(index);
    header.ifa_scope = RT_SCOPE_UNIVERSE;
    header.ifa_flags = IFA_F_PERMANENT;
    auto bytes = linuxAddressBytes(address);
    auto payload = nativeBytes(header) + netlinkAttribute(IFA_ADDRESS, bytes);
    if (address.isV4()) {
        payload += netlinkAttribute(IFA_LOCAL, bytes);
        if (value.prefix <= 30) {
            const quint32 mask = value.prefix == 0 ? 0 : 0xffffffffu << (32 - value.prefix);
            auto broadcast =
                IpAddress::parse(QHostAddress(address.native().toIPv4Address() | ~mask).toString()).value();
            payload += netlinkAttribute(IFA_BROADCAST, linuxAddressBytes(broadcast));
        }
    }
    return payload;
}
Status sendChange(quint16 type, quint16 flags, const QByteArray &payload, const TaskContext &context) {
    auto result = Netlink::request(NETLINK_ROUTE, type, flags | NLM_F_ACK, payload, context);
    return result ? success() : Status::failure(result.error());
}
struct NativeRoute {
    Route value;
    QByteArray payload;
};
Result<QVector<NativeRoute>> manualRoutes(LinuxPlatform &platform, const NetworkInterface &nic,
                                          const TaskContext &context) {
    rtmsg request{};
    request.rtm_family = AF_UNSPEC;
    auto messages = Netlink::request(NETLINK_ROUTE, RTM_GETROUTE, NLM_F_DUMP, nativeBytes(request), context);
    if (!messages)
        return Result<QVector<NativeRoute>>::failure(messages.error());
    QVector<NativeRoute> result;
    for (const auto &message : messages.value()) {
        if (message.type != RTM_NEWROUTE)
            continue;
        auto header = nativeValue<rtmsg>(message.payload);
        if (!header)
            return Result<QVector<NativeRoute>>::failure(linuxError(EBADMSG, "Manual route header"));
        if (header->rtm_protocol != RTPROT_STATIC || header->rtm_type != RTN_UNICAST ||
            (header->rtm_family != AF_INET && header->rtm_family != AF_INET6))
            continue;
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(rtmsg))));
        if (!attrs)
            return Result<QVector<NativeRoute>>::failure(attrs.error());
        auto table =
            nativeValue<quint32>(netlinkAttributeValue(attrs.value(), RTA_TABLE)).value_or(header->rtm_table);
        auto index = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), RTA_OIF)).value_or(0);
        if (table != RT_TABLE_MAIN || int(index) != nic.nativeId.toInt())
            continue;
        if (!netlinkAttributeValue(attrs.value(), RTA_MULTIPATH).isEmpty() ||
            !netlinkAttributeValue(attrs.value(), RTA_PREFSRC).isEmpty() ||
            !netlinkAttributeValue(attrs.value(), RTA_METRICS).isEmpty() ||
            !netlinkAttributeValue(attrs.value(), RTA_ENCAP).isEmpty())
            return Result<QVector<NativeRoute>>::failure(
                {ErrorCode::Unsupported, "Custom route attributes cannot be restored by this editor.", false,
                 "linux_changes"});
        auto raw = netlinkAttributeValue(attrs.value(), RTA_DST);
        if (raw.isEmpty())
            raw = QByteArray(header->rtm_family == AF_INET ? 4 : 16, '\0');
        auto address = linuxIp(header->rtm_family, raw);
        if (!address)
            return Result<QVector<NativeRoute>>::failure(address.error());
        auto prefix = IpSubnet::parse(address.value().text() + "/" + QString::number(header->rtm_dst_len));
        if (!prefix)
            return Result<QVector<NativeRoute>>::failure(prefix.error());
        Route value;
        value.interfaceId = nic.id;
        value.destination = prefix.value();
        value.nativeTable = QString::number(RT_TABLE_MAIN);
        value.metric = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), RTA_PRIORITY)).value_or(0);
        auto gateway = netlinkAttributeValue(attrs.value(), RTA_GATEWAY);
        if (!gateway.isEmpty()) {
            auto next = linuxIp(header->rtm_family, gateway, int(index));
            if (!next)
                return Result<QVector<NativeRoute>>::failure(next.error());
            value.gateway = next.value();
        }
        value.id = nativeIdentity(platform.descriptor(),
                                  "manual-route/" + nic.nativeId + "/" + prefix.value().text() + "/" +
                                      (value.gateway ? value.gateway->text() : QString()));
        result.push_back({value, message.payload});
    }
    return Result<QVector<NativeRoute>>::success(result);
}
QString routeKey(const Route &route) {
    return route.destination->text() + "/" + (route.gateway ? route.gateway->text() : QString()) + "/" +
           QString::number(route.metric.value_or(0));
}
QByteArray routeMessage(int index, const Route &route) {
    rtmsg header{};
    header.rtm_family = route.destination->network().isV4() ? AF_INET : AF_INET6;
    header.rtm_dst_len = quint8(route.destination->prefix());
    header.rtm_table = RT_TABLE_MAIN;
    header.rtm_protocol = RTPROT_STATIC;
    header.rtm_type = RTN_UNICAST;
    header.rtm_scope = route.gateway ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
    auto payload = nativeBytes(header) +
                   netlinkAttribute(RTA_DST, linuxAddressBytes(route.destination->network())) +
                   netlinkAttribute(RTA_OIF, nativeBytes(quint32(index))) +
                   netlinkAttribute(RTA_PRIORITY, nativeBytes(route.metric.value_or(0)));
    if (route.gateway)
        payload += netlinkAttribute(RTA_GATEWAY, linuxAddressBytes(*route.gateway));
    return payload;
}
} // namespace
Result<PlatformChangeValue> linuxKernelConfiguration(LinuxPlatform &platform, PlatformFeature feature,
                                                     const QString &id, const TaskContext &context) {
    auto nic = unmanagedInterface(platform, id, context);
    if (!nic)
        return Result<PlatformChangeValue>::failure(nic.error());
    if (feature == PlatformFeature::AddressWrite) {
        auto addresses = staticAddresses(id.toInt(), context);
        if (!addresses)
            return Result<PlatformChangeValue>::failure(addresses.error());
        AddressConfiguration value{id, {}};
        for (const auto &a : addresses.value())
            value.addresses.push_back(
                {IpAddress::parse(a.value.address).value(), a.value.prefix, AddressOrigin::Static, {}, {}});
        return Result<PlatformChangeValue>::success(value);
    }
    if (feature == PlatformFeature::RouteWrite) {
        auto routes = manualRoutes(platform, nic.value(), context);
        if (!routes)
            return Result<PlatformChangeValue>::failure(routes.error());
        RouteConfiguration value{id, {}};
        for (const auto &route : routes.value())
            value.routes.push_back(route.value);
        return Result<PlatformChangeValue>::success(value);
    }
    return platform.INetworkPlatform::configuration(feature, id, context);
}
Status linuxApplyKernel(LinuxPlatform &platform, const PlatformChange &change, const PrivilegePermit &permit,
                        const TaskContext &context) {
    auto nic = unmanagedInterface(platform, change.interfaceNativeId(), context);
    if (!nic)
        return Status::failure(nic.error());
    const int index = nic.value().nativeId.toInt();
    if (change.feature() == PlatformFeature::AddressWrite) {
        const auto &desired = std::get<AddressConfiguration>(change.value);
        auto old = staticAddresses(index, context);
        if (!old)
            return Status::failure(old.error());
        QSet<QString> keep;
        for (const auto &a : desired.addresses) {
            if (a.origin != AddressOrigin::Static || a.preferredUntil.isValid() || a.validUntil.isValid() ||
                a.address->native().isLinkLocal() || a.address->native().isLoopback() ||
                a.address->native().isMulticast())
                return Status::failure({ErrorCode::Unsupported,
                                        "Only infinite-lifetime global static addresses are supported.",
                                        false, "linux_changes"});
            keep.insert(a.address->text() + "/" + QString::number(a.prefix));
        }
        auto approved = permit.consume(change, platform.descriptor().hostIdentity);
        if (!approved)
            return approved;
        QSet<QString> removed;
        for (const auto &a : desired.addresses) {
            NativeAddressRecord value{a.address->text(), a.prefix, AddressOrigin::Static, {}, {}};
            bool found = false;
            for (const auto &existing : old.value())
                if (existing.value.address == value.address) {
                    if (existing.value.prefix == value.prefix)
                        found = true;
                    else {
                        auto removedStatus =
                            sendChange(RTM_DELADDR, 0, addressMessage(index, existing.value), context);
                        if (!removedStatus)
                            return removedStatus;
                        removed.insert(addressKey(existing.value));
                    }
                }
            if (!found) {
                auto result =
                    sendChange(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, addressMessage(index, value), context);
                if (!result)
                    return result;
            }
        }
        for (const auto &existing : old.value())
            if (!keep.contains(addressKey(existing.value)) && !removed.contains(addressKey(existing.value))) {
                auto result = sendChange(RTM_DELADDR, 0, addressMessage(index, existing.value), context);
                if (!result)
                    return result;
            }
        return success();
    }
    if (change.feature() == PlatformFeature::RouteWrite) {
        const auto &desired = std::get<RouteConfiguration>(change.value);
        auto old = manualRoutes(platform, nic.value(), context);
        if (!old)
            return Status::failure(old.error());
        QSet<QString> keep;
        for (const auto &route : desired.routes) {
            if (route.interfaceId != nic.value().id || route.nativeTable != QString::number(RT_TABLE_MAIN) ||
                !route.metric)
                return Status::failure(
                    {ErrorCode::InvalidInput,
                     "Manual route target, main table and metric must match the interface.", false,
                     "linux_changes"});
            auto key = routeKey(route);
            if (keep.contains(key))
                return Status::failure(linuxError(EEXIST, "Duplicate route"));
            keep.insert(key);
        }
        auto approved = permit.consume(change, platform.descriptor().hostIdentity);
        if (!approved)
            return approved;
        for (const auto &route : desired.routes) {
            bool found = false;
            for (const auto &existing : old.value())
                if (routeKey(existing.value) == routeKey(route))
                    found = true;
            if (!found) {
                auto result =
                    sendChange(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, routeMessage(index, route), context);
                if (!result)
                    return result;
            }
        }
        for (const auto &existing : old.value())
            if (!keep.contains(routeKey(existing.value))) {
                auto result = sendChange(RTM_DELROUTE, 0, existing.payload, context);
                if (!result)
                    return result;
            }
        return success();
    }
    return Status::failure(linuxError(EOPNOTSUPP, "Kernel configuration changes"));
}
} // namespace netraxis
