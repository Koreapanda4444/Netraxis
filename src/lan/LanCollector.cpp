#include "LanCollector.h"
#include <QMap>
#include <QSet>
namespace netraxis {
Result<LanCollection> LanCollector::collect(const PlatformSnapshot &snapshot, const LanPermit &permit,
                                            const WorkspaceContext &current, const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<LanCollection>::failure(ready.error());
    ready = permit.check(current);
    if (!ready)
        return Result<LanCollection>::failure(ready.error());
    LanCollection result{current,
                         permit.scope(),
                         snapshot.completedAt,
                         {},
                         {Availability::ReadOnly, Verification::Healthy,
                          "Passive observations from the authorized LAN scope."},
                         {}};
    const auto now = QDateTime::currentDateTimeUtc();
    if (!snapshot.completedAt.isValid() || snapshot.completedAt.msecsTo(now) < 0 ||
        snapshot.completedAt.msecsTo(now) >= 10000)
        return Result<LanCollection>::failure(
            {ErrorCode::Conflict, "The native LAN inventory is stale. Refresh it before collecting devices.",
             true, "lan_collector"});
    QMap<QString, LanDeviceObservation> merged;
    auto append = [&](std::optional<IpAddress> address, QByteArray hardware, DeviceEvidenceKind kind,
                      const QString &state, Evidence evidence, bool local) -> Status {
        auto ready = context.check();
        if (!ready)
            return ready;
        if (!address || !result.scope.contains(*address) || evidence.freshness(now) != Freshness::Fresh)
            return success();
        if (!usableHardwareAddress(hardware))
            hardware.clear();
        auto key = hardware.isEmpty()
                       ? "ip/" + result.scope.nativeInterfaceId + "/" + unscopedAddress(*address)
                       : "mac/" + QString::fromLatin1(hardware.toHex());
        if (!merged.contains(key) && merged.size() >= result.scope.recordLimit) {
            result.state.verification = Verification::Degraded;
            if (!result.limitations.contains(
                    "Device inventory was truncated at the authorized record limit."))
                result.limitations << "Device inventory was truncated at the authorized record limit.";
            return success();
        }
        auto &device = merged[key];
        if (device.identityKey.isEmpty()) {
            device.workspaceId = current.workspaceId;
            device.interfaceId = result.scope.interfaceId;
            device.nativeInterfaceId = result.scope.nativeInterfaceId;
            device.identityKey = key;
            device.hardwareAddress = hardware;
            device.observedAt = snapshot.completedAt;
            device.presence = DevicePresence::Observed;
            if (hardware.isEmpty())
                device.notes << "Hardware identity is unavailable; this address is provisional.";
        }
        LanAddressFact fact{address, kind, state, evidence};
        auto valid = fact.validate();
        if (!valid)
            return valid;
        bool duplicate = false;
        for (const auto &old : device.addresses)
            duplicate |= old.address == fact.address && old.kind == kind &&
                         old.evidence.source == fact.evidence.source;
        if (!duplicate && device.addresses.size() < 64)
            device.addresses.push_back(fact);
        device.localHost |= local;
        if (kind == DeviceEvidenceKind::Neighbor && state.compare("reachable", Qt::CaseInsensitive) == 0 &&
            !evidence.errorCode)
            device.presence = DevicePresence::Reachable;
        if (evidence.errorCode)
            result.state.verification = Verification::Degraded;
        return success();
    };
    if (snapshot.neighbors.observations) {
        for (const auto &item : *snapshot.neighbors.observations)
            if (item.value.interfaceId == result.scope.interfaceId &&
                item.value.nativeInterfaceId == result.scope.nativeInterfaceId) {
                auto saved = append(item.value.address, item.value.hardwareAddress,
                                    DeviceEvidenceKind::Neighbor, item.value.state, item.evidence, false);
                if (!saved)
                    return Result<LanCollection>::failure(saved.error());
            }
    } else {
        result.state.verification = Verification::Degraded;
        result.limitations << snapshot.neighbors.state.reason;
    }
    if (snapshot.interfaces.observations)
        for (const auto &nic : *snapshot.interfaces.observations)
            if (nic.value.id == result.scope.interfaceId &&
                nic.value.nativeId == result.scope.nativeInterfaceId) {
                for (const auto &address : nic.value.addresses) {
                    auto saved = append(address.address, nic.value.hardwareAddress,
                                        DeviceEvidenceKind::LocalInterface, "assigned", nic.evidence, true);
                    if (!saved)
                        return Result<LanCollection>::failure(saved.error());
                }
                if (snapshot.leases.observations)
                    for (const auto &lease : *snapshot.leases.observations)
                        if (lease.value.interfaceId == nic.value.id && lease.value.address) {
                            bool assigned = false;
                            for (const auto &address : nic.value.addresses)
                                assigned |= address.address && *address.address == *lease.value.address;
                            if (assigned) {
                                auto saved = append(lease.value.address, nic.value.hardwareAddress,
                                                    DeviceEvidenceKind::LocalDhcp, "local client lease",
                                                    lease.evidence, true);
                                if (!saved)
                                    return Result<LanCollection>::failure(saved.error());
                            }
                        }
            }
    for (const auto &device : merged) {
        auto valid = device.validate();
        if (!valid)
            return Result<LanCollection>::failure(valid.error());
        result.devices.push_back(device);
    }
    return normalizeDeviceIdentities(std::move(result));
}
Result<LanCollection> normalizeDeviceIdentities(LanCollection collection) {
    QMap<QString, QSet<QString>> known;
    for (const auto &device : collection.devices)
        if (!device.hardwareAddress.isEmpty())
            for (const auto &fact : device.addresses)
                if (fact.address)
                    known[unscopedAddress(*fact.address)].insert(device.identityKey);
    QSet<QString> removed;
    for (const auto &provisional : collection.devices) {
        if (!provisional.hardwareAddress.isEmpty() || provisional.addresses.isEmpty() ||
            !provisional.addresses.first().address)
            continue;
        const auto candidates = known.value(unscopedAddress(*provisional.addresses.first().address));
        if (candidates.size() != 1)
            continue;
        for (auto &device : collection.devices)
            if (device.identityKey == *candidates.cbegin()) {
                for (const auto &fact : provisional.addresses) {
                    bool duplicate = false;
                    for (const auto &old : device.addresses)
                        duplicate |= old.address == fact.address && old.kind == fact.kind &&
                                     old.evidence.source == fact.evidence.source;
                    if (!duplicate && device.addresses.size() < 64)
                        device.addresses.push_back(fact);
                }
                device.localHost |= provisional.localHost;
                if (provisional.presence == DevicePresence::Reachable)
                    device.presence = DevicePresence::Reachable;
                removed.insert(provisional.identityKey);
                break;
            }
    }
    collection.devices.removeIf([&](const auto &device) { return removed.contains(device.identityKey); });
    QMap<QString, QSet<QString>> owners;
    for (const auto &device : collection.devices)
        for (const auto &fact : device.addresses)
            if (fact.address)
                owners[unscopedAddress(*fact.address)].insert(device.identityKey);
    for (auto &device : collection.devices) {
        for (const auto &fact : device.addresses)
            if (fact.address && owners.value(unscopedAddress(*fact.address)).size() > 1) {
                device.identityConflict = true;
                device.presence = DevicePresence::Unknown;
                auto note = "Conflicting identities were observed for " + unscopedAddress(*fact.address) +
                            ". Address ownership is unresolved.";
                if (!device.notes.contains(note) && device.notes.size() < 32)
                    device.notes << note;
            }
        auto valid = device.validate();
        if (!valid)
            return Result<LanCollection>::failure(valid.error());
    }
    return Result<LanCollection>::success(std::move(collection));
}
} // namespace netraxis
