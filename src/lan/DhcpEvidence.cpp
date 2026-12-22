#include "DhcpEvidence.h"
namespace netraxis {
Result<LanCollection> mergeReportedLeases(LanCollection collection, const QVector<ReportedDhcpLease> &leases,
                                          const WorkspaceContext &current) {
    if (leases.size() > 1024 || collection.context.workspaceId != current.workspaceId ||
        collection.context.environmentSignature != current.environmentSignature ||
        collection.context.generation != current.generation)
        return Result<LanCollection>::failure(
            {ErrorCode::Conflict,
             "DHCP observations belong to another workspace or exceed the inventory limit.", false,
             "dhcp_evidence"});
    auto now = QDateTime::currentDateTimeUtc();
    for (const auto &lease : leases) {
        auto valid = lease.validate();
        if (!valid)
            return Result<LanCollection>::failure(valid.error());
        if (lease.workspaceId != current.workspaceId)
            return Result<LanCollection>::failure({ErrorCode::Conflict,
                                                   "DHCP observations belong to another workspace.", false,
                                                   "dhcp_evidence"});
        if (!collection.scope.contains(*lease.address) || lease.evidence.freshness(now) != Freshness::Fresh ||
            (lease.expiresAt.isValid() && lease.expiresAt <= now))
            continue;
        auto identity =
            lease.hardwareAddress.isEmpty()
                ? "ip/" + collection.scope.nativeInterfaceId + "/" + unscopedAddress(*lease.address)
                : "mac/" + QString::fromLatin1(lease.hardwareAddress.toHex());
        auto found = std::find_if(collection.devices.begin(), collection.devices.end(),
                                  [&](const auto &device) { return device.identityKey == identity; });
        if (found == collection.devices.end()) {
            if (collection.devices.size() >= collection.scope.recordLimit) {
                collection.state.verification = Verification::Degraded;
                continue;
            }
            LanDeviceObservation device;
            device.workspaceId = current.workspaceId;
            device.interfaceId = collection.scope.interfaceId;
            device.nativeInterfaceId = collection.scope.nativeInterfaceId;
            device.identityKey = identity;
            device.hardwareAddress = lease.hardwareAddress;
            device.observedAt = collection.capturedAt;
            device.presence = DevicePresence::Observed;
            collection.devices.push_back(device);
            found = std::prev(collection.devices.end());
        }
        bool duplicate = false;
        for (const auto &fact : found->addresses)
            duplicate |= fact.address == lease.address && fact.kind == DeviceEvidenceKind::RouterDhcp &&
                         fact.evidence.source == lease.evidence.source;
        if (!duplicate && found->addresses.size() < 64)
            found->addresses.push_back(
                {lease.address, DeviceEvidenceKind::RouterDhcp, "router-reported lease", lease.evidence});
    }
    return normalizeDeviceIdentities(std::move(collection));
}
} // namespace netraxis
