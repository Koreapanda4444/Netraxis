#pragma once
#include "LanCollector.h"
#include "storage/CoreRepository.h"
namespace netraxis {
struct DeviceMerge {
    LanCollection collection;
    QVector<LanDeviceRecord> records;
    QStringList issues;
};
class DeviceRegistry final {
  public:
    explicit DeviceRegistry(CoreRepository &repository) : repository_(repository) {}
    Result<DeviceMerge> merge(LanCollection collection, const WorkspaceContext &current);

  private:
    CoreRepository &repository_;
};
} // namespace netraxis
