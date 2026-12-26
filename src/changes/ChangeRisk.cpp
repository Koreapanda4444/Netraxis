#include "ChangeRisk.h"
namespace netraxis {
ChangeRiskReport assessChangeRisk(const NetworkChangePlan &p) {
    ChangeRiskReport r;
    if (!p.validate(false)) {
        r.configurationReversible = false;
        r.automaticCompensationAllowed = false;
        r.manualRecovery << "Invalid plans require inspection and a new preview.";
        return r;
    }
    for (const auto &step : p.steps()) {
        if (step.setting.kind == SettingKind::HostFirewall || step.setting.kind == SettingKind::PortMapping ||
            step.setting.kind == SettingKind::RouterFirewall) {
            if (step.setting.operation == "create")
                r.risks << ChangeRisk{ChangeRiskKind::Exposure, step.setting.id,
                                      "The planned rule or mapping can admit inbound traffic to the selected "
                                      "port and peer scope."};
            r.risks << ChangeRisk{ChangeRiskKind::UnverifiedPolicy, step.setting.id,
                                  "Readback verifies this owned configuration; other firewall policy and "
                                  "application behavior remain independent."};
        }
        if (step.setting.kind != SettingKind::HostFirewall) {
            r.mayDisconnect = true;
            r.risks << ChangeRisk{ChangeRiskKind::ConnectivityLoss, step.setting.id,
                                  "Router configuration reload or DHCP behavior may interrupt access. "
                                  "Recovery requires a reachable device."};
        }
        if (step.setting.kind == SettingKind::DhcpReservation)
            r.risks << ChangeRisk{ChangeRiskKind::LeaseSideEffect, step.setting.id,
                                  "Removing a reservation does not revoke leases already issued; traffic and "
                                  "client state cannot be fully rewound."};
        if (!step.setting.reversible ||
            (step.target.adapterId != "native" && step.target.adapterId != "openwrt")) {
            r.configurationReversible = false;
            r.automaticCompensationAllowed = false;
            r.risks << ChangeRisk{ChangeRiskKind::RecoveryUnavailable, step.setting.id,
                                  "No verified inverse write contract exists for this step."};
        }
        if (step.setting.operation == "delete") {
            r.automaticCompensationAllowed = false;
            r.risks << ChangeRisk{ChangeRiskKind::RecoveryUnavailable, step.setting.id,
                                  "Automatic recovery will not recreate an inbound exposure after Close. "
                                  "Reopening needs a fresh publication intent and approval."};
        }
    }
    r.manualRecovery = {"Keep a local path to each affected device before applying router changes.",
                        "If identity, ownership or current state diverges, preserve the resource and review "
                        "the journal; never retry an uncertain mutation blindly.",
                        "Successful compensation restores recorded configuration only. Interrupted "
                        "connections, remote client actions and issued leases are not reversible."};
    return r;
}
} // namespace netraxis
