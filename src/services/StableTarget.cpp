#include "StableTarget.h"
namespace netraxis {
bool routerWriteAvailable(const RouterProbeReport &r, RouterCapabilityKind kind, const QUuid &id) {
    if (!r.validate(id) || !r.authenticated || !r.administrator ||
        r.checkedAt.msecsTo(QDateTime::currentDateTimeUtc()) < 0 ||
        r.checkedAt.msecsTo(QDateTime::currentDateTimeUtc()) > 30000)
        return false;
    for (const auto &c : r.capabilities)
        if (c.kind == kind && c.canWrite && c.state.availability == Availability::Supported && c.evidence &&
            c.evidence->freshness() == Freshness::Fresh)
            return true;
    return false;
}
StableTargetPlan planStableTarget(const ServicePublishIntent &i, const ListeningService &s,
                                  const PlatformSnapshot &snapshot, const RouterTopologyFacts *server,
                                  const RouterProbeReport *report, const QVector<DhcpReservation> &existing) {
    StableTargetPlan out;
    if (!i.validateFor(s) || !snapshot.interfaces.observations) {
        out.blockers << "Select a fresh listener and current local address.";
        return out;
    }
    const NetworkInterface *nic = nullptr;
    const InterfaceAddress *address = nullptr;
    for (const auto &n : *snapshot.interfaces.observations)
        if (n.value.id == i.interfaceId && n.value.hostId == s.hostId && n.value.operational == true &&
            n.evidence.freshness() == Freshness::Fresh)
            for (const auto &a : n.value.addresses)
                if (a.address && a.address->text() == i.targetAddress) {
                    nic = &n.value;
                    address = &a;
                }
    if (!nic || !address) {
        out.blockers << "The selected local address is no longer assigned.";
        return out;
    }
    if (address->origin == AddressOrigin::Static) {
        out.alreadyStable = true;
        out.warnings
            << "A static address is configured; uniqueness and upstream routing still need preflight checks.";
        return out;
    }
    if (address->origin != AddressOrigin::Dhcp || !address->address->isV4() ||
        !usableHardwareAddress(nic->hardwareAddress)) {
        out.blockers << "Dynamic, privacy or unknown address origin cannot be made stable by the available "
                        "IPv4 reservation contract.";
        return out;
    }
    if (!server || !server->validate() || server->routerId != i.firstRouterId) {
        out.blockers << "A fresh identified DHCP server router is required.";
        return out;
    }
    bool authoritative = false;
    if (snapshot.leases.observations)
        for (const auto &lease : *snapshot.leases.observations)
            if (lease.value.interfaceId == i.interfaceId && lease.value.address &&
                lease.value.address->text() == i.targetAddress && lease.value.server &&
                lease.evidence.freshness() == Freshness::Fresh)
                for (const auto &lan : server->lan)
                    if (lan.address == lease.value.server->text())
                        authoritative = true;
    if (!authoritative) {
        out.blockers << "The native lease server does not corroborate the selected reservation router.";
        return out;
    }
    for (const auto &r : existing)
        if (r.validate() && r.routerId == i.firstRouterId && r.workspaceId == i.context.workspaceId &&
            r.enabled && r.address && r.evidence.freshness() == Freshness::Fresh) {
            if (r.address->text() == i.targetAddress && r.hardwareAddress != nic->hardwareAddress) {
                out.blockers << "The requested address is reserved for another hardware identity.";
                return out;
            }
            if (r.hardwareAddress == nic->hardwareAddress) {
                if (r.address->text() != i.targetAddress) {
                    out.blockers << "This hardware identity already has a different reservation; existing "
                                    "settings are preserved.";
                    return out;
                }
                out.alreadyStable = true;
                return out;
            }
        }
    if (!report || !routerWriteAvailable(*report, RouterCapabilityKind::DhcpReservations, i.firstRouterId)) {
        out.blockers << "DHCP reservation writes are unsupported, unauthorized or unverified on this router.";
        return out;
    }
    PlannedSetting step;
    step.id = QUuid::createUuid();
    step.ownerId = i.id;
    step.deviceId = i.firstRouterId;
    step.kind = SettingKind::DhcpReservation;
    step.description = "Reserve current target " + i.targetAddress + " for " +
                       QString::fromLatin1(nic->hardwareAddress.toHex(':'));
    step.desired = {{"address", i.targetAddress},
                    {"mac", QString::fromLatin1(nic->hardwareAddress.toHex(':'))},
                    {"name", "netraxis-" + i.id.toString(QUuid::Id128).left(20)}};
    step.risks = {"Reservation changes affect future leases; lease-server identity and current address must "
                  "remain valid. No client address change is performed."};
    out.reservation = step;
    return out;
}
} // namespace netraxis
