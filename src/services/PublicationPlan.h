#pragma once
#include "PublishIntent.h"
#include "platform/base/NetworkPlatform.h"
namespace netraxis {
enum class SettingKind { HostFirewall, DhcpReservation, PortMapping, RouterFirewall };
struct PlannedSetting {
    QUuid id, ownerId, deviceId;
    SettingKind kind = SettingKind::HostFirewall;
    QString operation = "create", description;
    QJsonObject desired;
    QStringList risks;
    bool reversible = true;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<PlannedSetting> fromJson(const QJsonObject &);
};
struct PublicationDraft {
    ServicePublishIntent intent;
    ListeningService service;
    QVector<PlannedSetting> steps;
    QStringList blockers, warnings;
    bool executable() const { return blockers.isEmpty() && !steps.isEmpty(); }
};
Result<PlannedSetting> planHostFirewall(const ServicePublishIntent &, const ListeningService &,
                                        const PlatformSnapshot &);
Result<PlatformChange> hostFirewallChange(const PlannedSetting &);
} // namespace netraxis
