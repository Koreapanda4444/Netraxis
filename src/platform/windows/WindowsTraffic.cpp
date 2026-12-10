#include "WindowsNative.h"
#include "WindowsPlatform.h"
namespace netraxis {
Result<QVector<Observation<InterfaceCounters>>> WindowsPlatform::traffic(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<InterfaceCounters>>>::failure(ready.error());
    MIB_IF_TABLE2 *raw = nullptr;
    auto code = GetIfTable2(&raw);
    if (code != NO_ERROR)
        return Result<QVector<Observation<InterfaceCounters>>>::failure(
            windowsError(code, "Interface counters"));
    std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    QVector<Observation<InterfaceCounters>> result;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<InterfaceCounters>>>::failure(ready.error());
        const auto &r = raw->Table[i];
        InterfaceCounters value;
        value.nativeInterfaceId = QString::number(r.InterfaceIndex);
        value.receivedBytes = r.InOctets;
        value.transmittedBytes = r.OutOctets;
        value.receivedPackets = r.InUcastPkts + r.InNUcastPkts;
        value.transmittedPackets = r.OutUcastPkts + r.OutNUcastPkts;
        value = counters_.sample(value);
        result.push_back(nativeObservation(value, descriptor(), "traffic/" + value.nativeInterfaceId,
                                           "Windows.GetIfTable2"));
    }
    return Result<QVector<Observation<InterfaceCounters>>>::success(result);
}
} // namespace netraxis
