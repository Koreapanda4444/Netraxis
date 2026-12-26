#pragma once
#include "TopologyGraph.h"
#include "platform/base/PlatformCoordinator.h"
namespace netraxis {
class TopologyBuilder final {
  public:
    static Result<TopologyGraph> host(const WorkspaceContext &, const PlatformSnapshot &);
    static Status routers(TopologyGraph &, const QVector<RouterProfile> &);
};
} // namespace netraxis
