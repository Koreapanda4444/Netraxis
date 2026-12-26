#pragma once
#include "PublicationPlan.h"
#include "domain/DhcpModels.h"
#include "routers/RouterAdapter.h"
namespace netraxis {
struct StableTargetPlan {
    bool alreadyStable = false;
    std::optional<PlannedSetting> reservation;
    QStringList blockers, warnings;
};
bool routerWriteAvailable(const RouterProbeReport &, RouterCapabilityKind, const QUuid &);
StableTargetPlan planStableTarget(const ServicePublishIntent &, const ListeningService &,
                                  const PlatformSnapshot &, const RouterTopologyFacts *server = nullptr,
                                  const RouterProbeReport *capabilities = nullptr,
                                  const QVector<DhcpReservation> &existing = {});
} // namespace netraxis
