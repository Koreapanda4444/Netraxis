#include "WindowsNative.h"
#include "WindowsPlatform.h"
namespace netraxis {
Result<QVector<Observation<Route>>> WindowsPlatform::routes(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<Route>>>::failure(ready.error());
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<Route>>>::failure(nics.error());
    QHash<QString, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId, nic.value.id);
    MIB_IPFORWARD_TABLE2 *raw = nullptr;
    auto code = GetIpForwardTable2(AF_UNSPEC, &raw);
    if (code != NO_ERROR)
        return Result<QVector<Observation<Route>>>::failure(windowsError(code, "Route inventory"));
    std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    QVector<Observation<Route>> result;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<Route>>>::failure(ready.error());
        const auto &row = raw->Table[i];
        const auto key = QString::number(row.InterfaceIndex);
        if (!ids.contains(key))
            continue;
        auto destination = windowsAddress(reinterpret_cast<const SOCKADDR *>(&row.DestinationPrefix.Prefix));
        if (!destination)
            continue;
        auto prefix = IpSubnet::parse(destination.value().text().section('%', 0, 0) + "/" +
                                      QString::number(row.DestinationPrefix.PrefixLength));
        if (!prefix)
            continue;
        Route value;
        value.interfaceId = ids.value(key);
        value.destination = prefix.value();
        value.metric = row.Metric;
        value.nativeTable = "main";
        auto gateway = windowsAddress(reinterpret_cast<const SOCKADDR *>(&row.NextHop));
        if (gateway && !gateway.value().native().isNull() && gateway.value().text() != "0.0.0.0" &&
            gateway.value().text() != "::")
            value.gateway = gateway.value();
        value.id = nativeIdentity(descriptor(), "route/" + key + "/" + prefix.value().text() + "/" +
                                                    (value.gateway ? value.gateway->text() : QString()));
        auto valid = value.validate();
        if (!valid)
            return Result<QVector<Observation<Route>>>::failure(valid.error());
        auto observation = nativeObservation(value, descriptor(), "route/" + value.id.toString(),
                                             "Windows.GetIpForwardTable2");
        observation.evidence.subjectId = value.id;
        result.push_back(observation);
    }
    return Result<QVector<Observation<Route>>>::success(result);
}
} // namespace netraxis
