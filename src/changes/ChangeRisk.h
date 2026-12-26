#pragma once
#include "NetworkChangePlan.h"
namespace netraxis {
enum class ChangeRiskKind {
    Exposure,
    ConnectivityLoss,
    LeaseSideEffect,
    RecoveryUnavailable,
    UnverifiedPolicy
};
struct ChangeRisk {
    ChangeRiskKind kind;
    QUuid stepId;
    QString explanation;
};
struct ChangeRiskReport {
    QVector<ChangeRisk> risks;
    bool mayDisconnect = false, configurationReversible = true, trafficEffectsReversible = false,
         automaticCompensationAllowed = true;
    QStringList manualRecovery;
};
ChangeRiskReport assessChangeRisk(const NetworkChangePlan &);
} // namespace netraxis
