#include "DeviceReachability.h"
namespace netraxis {
Result<DeviceEchoResult> DeviceReachability::measure(const LanDeviceObservation &device,
                                                     const IpAddress &address, const LanPermit &permit,
                                                     const WorkspaceContext &current,
                                                     const PlatformSnapshot &snapshot,
                                                     const TaskContext &task, int timeoutMs) {
    auto ready = permit.check(current);
    if (!ready)
        return Result<DeviceEchoResult>::failure(ready.error());
    const auto &scope = permit.scope();
    if (device.deviceId.isNull() || device.workspaceId != current.workspaceId ||
        device.interfaceId != scope.interfaceId || device.identityConflict || device.localHost ||
        !scope.contains(address) || device.observedAt.msecsTo(QDateTime::currentDateTimeUtc()) < 0 ||
        device.observedAt.msecsTo(QDateTime::currentDateTimeUtc()) > 30000)
        return Result<DeviceEchoResult>::failure(
            {ErrorCode::Conflict, "Select a recently observed, unambiguous device on the authorized LAN.",
             false, "device_echo"});
    bool observed = false;
    for (const auto &fact : device.addresses)
        observed |= fact.address && *fact.address == address;
    if (!observed)
        return Result<DeviceEchoResult>::failure({ErrorCode::InvalidInput,
                                                  "This address was not observed for the selected device.",
                                                  false, "device_echo"});
    bool validIndex = false;
    auto index = scope.nativeInterfaceId.toUInt(&validIndex);
    if (!validIndex || !index || !snapshot.interfaces.observations)
        return Result<DeviceEchoResult>::failure(
            {ErrorCode::Unsupported, "The native interface cannot be selected for an echo request.", false,
             "device_echo"});
    for (const auto &nic : *snapshot.interfaces.observations)
        if (nic.value.id == scope.interfaceId && nic.value.nativeId == scope.nativeInterfaceId &&
            nic.evidence.freshness() == Freshness::Fresh && !nic.evidence.errorCode)
            for (const auto &source : nic.value.addresses)
                if (source.address && source.address->isV4() == address.isV4() &&
                    scope.contains(*source.address)) {
                    auto response = nativeEcho(*source.address, address, index, timeoutMs, task);
                    return response ? Result<DeviceEchoResult>::success(
                                          {current, device.deviceId, address, response.value()})
                                    : Result<DeviceEchoResult>::failure(response.error());
                }
    return Result<DeviceEchoResult>::failure(
        {ErrorCode::Conflict, "No fresh source address exists on this LAN interface.", false, "device_echo"});
}
} // namespace netraxis
