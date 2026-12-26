#pragma once
#include "ServiceInventory.h"
namespace netraxis {
enum class FieldMatch { Match, Mismatch, Unknown };
FieldMatch matchFirewallPorts(const QString &, quint16);
struct FirewallServiceLink {
    QUuid endpointId;
    QString nativeRuleId, name, action, ownerTag;
    bool applicationMatched = false, portMatched = false;
    Evidence evidence;
    QStringList unresolvedConditions;
};
struct ServiceFirewallAssessment {
    bool inventoryAvailable = false;
    QVector<FirewallServiceLink> candidates;
    QStringList limitations;
};
ServiceFirewallAssessment linkServiceFirewall(const ListeningService &, const PlatformSnapshot &);
} // namespace netraxis
