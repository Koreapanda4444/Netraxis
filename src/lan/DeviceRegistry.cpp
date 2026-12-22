#include "DeviceRegistry.h"
#include <QMap>
namespace netraxis {
Result<DeviceMerge> DeviceRegistry::merge(LanCollection collection, const WorkspaceContext &current) {
    if (collection.context.workspaceId != current.workspaceId ||
        collection.context.environmentSignature != current.environmentSignature ||
        collection.context.generation != current.generation || !collection.capturedAt.isValid() ||
        collection.capturedAt.msecsTo(QDateTime::currentDateTimeUtc()) < 0 ||
        collection.capturedAt.msecsTo(QDateTime::currentDateTimeUtc()) > 30000)
        return Result<DeviceMerge>::failure({ErrorCode::Conflict,
                                             "Discarded LAN observations from an older workspace connection.",
                                             false, "device_registry"});
    auto profiles = repository_.linkedDeviceProfiles(current.workspaceId);
    if (!profiles)
        return Result<DeviceMerge>::failure(profiles.error());
    QMap<QByteArray, QVector<QUuid>> known;
    for (const auto &profile : profiles.value())
        if (usableHardwareAddress(profile.hardwareAddress))
            known[profile.hardwareAddress].push_back(profile.id);
    DeviceMerge result{collection, {}, {}};
    result.collection.devices.clear();
    auto saved = repository_.transaction([&]() -> Status {
        for (const auto &device : collection.devices) {
            auto candidates = known.value(device.hardwareAddress);
            if (candidates.size() > 1) {
                result.issues << "Multiple saved profiles share hardware address " +
                                     QString::fromLatin1(device.hardwareAddress.toHex(':')) +
                                     "; automatic identity assignment was skipped.";
                continue;
            }
            auto record = repository_.observeDevice(device, candidates.isEmpty() ? QUuid() : candidates[0]);
            if (!record)
                return Status::failure(record.error());
            result.records.push_back(record.value());
            result.collection.devices.push_back(record.value().latest);
        }
        return success();
    });
    if (!saved)
        return Result<DeviceMerge>::failure(saved.error());
    if (!result.issues.isEmpty())
        result.collection.state.verification = Verification::Degraded;
    return Result<DeviceMerge>::success(result);
}
} // namespace netraxis
