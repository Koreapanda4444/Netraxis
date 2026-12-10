#include "WindowsRouteChanges.h"
#include "WindowsPlatform.h"
#include "platform/base/PrivilegeBroker.h"
#include <QSet>
namespace netraxis {
namespace {
QString routeKey(const MIB_IPFORWARD_ROW2 &r) {
    auto destination = windowsAddress(reinterpret_cast<const SOCKADDR *>(&r.DestinationPrefix.Prefix));
    auto gateway = windowsAddress(reinterpret_cast<const SOCKADDR *>(&r.NextHop));
    return (destination ? destination.value().text().section('%', 0, 0) : QString()) + "/" +
           QString::number(r.DestinationPrefix.PrefixLength) + "/" +
           (gateway ? gateway.value().text() : QString());
}
Result<QVector<MIB_IPFORWARD_ROW2>> manualRoutes(const QString &id, const TaskContext &context) {
    bool ok = false;
    auto index = id.toUInt(&ok);
    if (!ok || !index)
        return Result<QVector<MIB_IPFORWARD_ROW2>>::failure(
            windowsError(ERROR_INVALID_PARAMETER, "Route interface ID"));
    MIB_IPFORWARD_TABLE2 *raw = nullptr;
    auto code = GetIpForwardTable2(AF_UNSPEC, &raw);
    if (code != NO_ERROR)
        return Result<QVector<MIB_IPFORWARD_ROW2>>::failure(windowsError(code, "Manual route inventory"));
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    QVector<MIB_IPFORWARD_ROW2> rows;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<MIB_IPFORWARD_ROW2>>::failure(ready.error());
        const auto &r = raw->Table[i];
        if (r.InterfaceIndex == index && r.Protocol == MIB_IPPROTO_NETMGMT) {
            if (r.ValidLifetime != 0xffffffffu || r.PreferredLifetime != 0xffffffffu)
                return Result<QVector<MIB_IPFORWARD_ROW2>>::failure(
                    {ErrorCode::Unsupported,
                     "Finite-lifetime manual routes cannot be restored by this editor.", false, "windows"});
            rows.push_back(r);
        }
    }
    return Result<QVector<MIB_IPFORWARD_ROW2>>::success(rows);
}
} // namespace
Result<PlatformChangeValue> windowsRouteConfiguration(WindowsPlatform &platform, const QString &id,
                                                      const TaskContext &context) {
    auto nics = platform.interfaces(context);
    if (!nics)
        return Result<PlatformChangeValue>::failure(nics.error());
    QUuid interfaceId;
    for (const auto &nic : nics.value())
        if (nic.value.nativeId == id) {
            if (nic.value.kind == InterfaceKind::Loopback)
                return Result<PlatformChangeValue>::failure(
                    windowsError(ERROR_NOT_SUPPORTED, "Loopback route changes"));
            interfaceId = nic.value.id;
        }
    if (interfaceId.isNull())
        return Result<PlatformChangeValue>::failure(windowsError(ERROR_NOT_FOUND, "Route interface"));
    auto rows = manualRoutes(id, context);
    if (!rows)
        return Result<PlatformChangeValue>::failure(rows.error());
    RouteConfiguration result{id, {}};
    for (const auto &native : rows.value()) {
        auto dest = windowsAddress(reinterpret_cast<const SOCKADDR *>(&native.DestinationPrefix.Prefix));
        if (!dest)
            return Result<PlatformChangeValue>::failure(dest.error());
        auto prefix = IpSubnet::parse(dest.value().text().section('%', 0, 0) + "/" +
                                      QString::number(native.DestinationPrefix.PrefixLength));
        if (!prefix)
            return Result<PlatformChangeValue>::failure(prefix.error());
        Route value;
        value.id = nativeIdentity(platform.descriptor(), "route/" + id + "/" + routeKey(native));
        value.interfaceId = interfaceId;
        value.destination = prefix.value();
        value.metric = native.Metric;
        value.nativeTable = "main";
        auto gateway = windowsAddress(reinterpret_cast<const SOCKADDR *>(&native.NextHop));
        if (gateway && gateway.value().text() != "0.0.0.0" && gateway.value().text() != "::")
            value.gateway = gateway.value();
        result.routes.push_back(value);
    }
    return Result<PlatformChangeValue>::success(result);
}
Status windowsApplyRoutes(WindowsPlatform &platform, const PlatformChange &change,
                          const PrivilegePermit &permit, const TaskContext &context) {
    const auto &desired = std::get<RouteConfiguration>(change.value);
    auto baseline = windowsRouteConfiguration(platform, desired.interfaceNativeId, context);
    if (!baseline)
        return Status::failure(baseline.error());
    auto old = manualRoutes(desired.interfaceNativeId, context);
    if (!old)
        return Status::failure(old.error());
    auto nics = platform.interfaces(context);
    if (!nics)
        return Status::failure(nics.error());
    QUuid target;
    for (const auto &nic : nics.value())
        if (nic.value.nativeId == desired.interfaceNativeId)
            target = nic.value.id;
    QVector<MIB_IPFORWARD_ROW2> rows;
    QSet<QString> seen;
    for (const auto &route : desired.routes) {
        if (route.interfaceId != target || route.nativeTable != "main" || !route.metric)
            return Status::failure(
                {ErrorCode::InvalidInput,
                 "Route target, main table and explicit metric must match the approved interface.", false,
                 "windows"});
        MIB_IPFORWARD_ROW2 row;
        InitializeIpForwardEntry(&row);
        row.InterfaceIndex = desired.interfaceNativeId.toUInt();
        auto destination = windowsSockaddr(route.destination->network());
        if (!destination)
            return Status::failure(destination.error());
        row.DestinationPrefix.Prefix = destination.value();
        row.DestinationPrefix.PrefixLength = UCHAR(route.destination->prefix());
        row.SitePrefixLength = UCHAR(route.destination->prefix());
        auto gateway = windowsSockaddr(
            route.gateway ? *route.gateway
                          : IpAddress::parse(route.destination->network().isV4() ? "0.0.0.0" : "::").value());
        if (!gateway)
            return Status::failure(gateway.error());
        row.NextHop = gateway.value();
        row.Metric = *route.metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.ValidLifetime = row.PreferredLifetime = 0xffffffffu;
        auto key = routeKey(row);
        if (seen.contains(key))
            return Status::failure(windowsError(ERROR_DUP_NAME, "Duplicate route"));
        seen.insert(key);
        rows.push_back(row);
    }
    auto ready = context.check();
    if (!ready)
        return ready;
    auto approved = permit.consume(change, platform.descriptor().hostIdentity);
    if (!approved)
        return approved;
    for (const auto &row : rows) {
        ready = context.check();
        if (!ready)
            return ready;
        bool found = false;
        for (const auto &existing : old.value())
            if (routeKey(existing) == routeKey(row)) {
                found = true;
                if (existing.Metric != row.Metric) {
                    auto updated = existing;
                    updated.Metric = row.Metric;
                    auto code = SetIpForwardEntry2(&updated);
                    if (code != NO_ERROR)
                        return Status::failure(windowsError(code, "Set route metric"));
                }
                break;
            }
        if (!found) {
            auto code = CreateIpForwardEntry2(&row);
            if (code != NO_ERROR)
                return Status::failure(windowsError(code, "Create manual route"));
        }
    }
    for (const auto &row : old.value())
        if (!seen.contains(routeKey(row))) {
            ready = context.check();
            if (!ready)
                return ready;
            auto code = DeleteIpForwardEntry2(&row);
            if (code != NO_ERROR)
                return Status::failure(windowsError(code, "Remove manual route"));
        }
    return success();
}
} // namespace netraxis
