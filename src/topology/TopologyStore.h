#pragma once
#include "TopologyGraph.h"
#include "storage/SqliteStore.h"
namespace netraxis {
class TopologyStore final {
  public:
    explicit TopologyStore(SqliteStore &store) : store_(store) {}
    Status save(const TopologyGraph &);
    Result<QVector<TopologyGraph>> history(const QUuid &workspace, int limit = 20);

  private:
    SqliteStore &store_;
};
} // namespace netraxis
