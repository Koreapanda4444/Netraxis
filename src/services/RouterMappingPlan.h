#pragma once
#include "StableTarget.h"
#include "routers/PortMapping.h"
namespace netraxis {
struct RouterMappingContext {
    RouterTopologyFacts router;
    RouterProbeReport capabilities;
    QString sourceZone, destinationZone;
    MappingInventory inventory;
    Evidence inventoryEvidence;
};
Result<RouterMappingContext> openWrtMappingContext(const RouterTopologyFacts &, const RouterProbeReport &,
                                                   const QJsonObject &interfaces, const QJsonObject &firewall,
                                                   const QString &internalAddress);
Result<PlannedSetting> planSingleRouterMapping(const ServicePublishIntent &, const ListeningService &,
                                               const RouterMappingContext &);
Result<QVector<PlannedSetting>> planMultiRouterMappings(const ServicePublishIntent &,
                                                        const ListeningService &, const RouterChain &,
                                                        const QMap<QUuid, RouterMappingContext> &);
} // namespace netraxis
