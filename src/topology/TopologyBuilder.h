#pragma once
#include "TopologyGraph.h"
#include "platform/base/PlatformCoordinator.h"
#include "domain/AccessPointModels.h"
namespace netraxis {
class TopologyBuilder final {
  public:
    static Result<TopologyGraph> host(const WorkspaceContext &, const PlatformSnapshot &);
    static Status routers(TopologyGraph &, const QVector<RouterProfile> &);
    static Status devices(TopologyGraph &, const QVector<LanDeviceObservation> &,
                          const QVector<AccessPointRecord> &);
};
} // namespace netraxis
