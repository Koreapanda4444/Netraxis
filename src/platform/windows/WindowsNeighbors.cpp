#include "WindowsNative.h"
#include "WindowsPlatform.h"
namespace netraxis {
Result<QVector<Observation<NeighborRecord>>> WindowsPlatform::neighbors(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<NeighborRecord>>>::failure(ready.error());
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<NeighborRecord>>>::failure(nics.error());
    QHash<QString, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId, nic.value.id);
    MIB_IPNET_TABLE2 *raw = nullptr;
    auto code = GetIpNetTable2(AF_UNSPEC, &raw);
    if (code != NO_ERROR)
        return Result<QVector<Observation<NeighborRecord>>>::failure(
            windowsError(code, "Neighbor inventory"));
    std::unique_ptr<MIB_IPNET_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    QVector<Observation<NeighborRecord>> result;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<NeighborRecord>>>::failure(ready.error());
        const auto &row = raw->Table[i];
        auto key = QString::number(row.InterfaceIndex);
        if (!ids.contains(key))
            continue;
        auto address = windowsAddress(reinterpret_cast<const SOCKADDR *>(&row.Address));
        if (!address)
            continue;
        NeighborRecord value;
        value.interfaceId = ids.value(key);
        value.nativeInterfaceId = key;
        value.address = address.value();
        value.hardwareAddress =
            QByteArray(reinterpret_cast<const char *>(row.PhysicalAddress),
                       int(qMin<ULONG>(row.PhysicalAddressLength, IF_MAX_PHYS_ADDRESS_LENGTH)));
        value.router = row.IsRouter != 0;
        switch (row.State) {
        case NlnsUnreachable:
            value.state = "unreachable";
            break;
        case NlnsIncomplete:
            value.state = "incomplete";
            break;
        case NlnsProbe:
            value.state = "probe";
            break;
        case NlnsDelay:
            value.state = "delay";
            break;
        case NlnsStale:
            value.state = "stale";
            break;
        case NlnsReachable:
            value.state = "reachable";
            break;
        case NlnsPermanent:
            value.state = "permanent";
            break;
        default:
            value.state = "unknown";
            break;
        }
        result.push_back(nativeObservation(
            value, descriptor(), "neighbor/" + key + "/" + address.value().text(), "Windows.GetIpNetTable2"));
    }
    return Result<QVector<Observation<NeighborRecord>>>::success(result);
}
} // namespace netraxis
