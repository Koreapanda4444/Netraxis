#pragma once
#include "LanCollector.h"
#include "platform/base/NativeEcho.h"
namespace netraxis {
struct DeviceEchoResult {
    WorkspaceContext context;
    QUuid deviceId;
    std::optional<IpAddress> address;
    EchoSample sample;
};
class DeviceReachability final {
  public:
    static Result<DeviceEchoResult> measure(const LanDeviceObservation &device, const IpAddress &address,
                                            const LanPermit &permit, const WorkspaceContext &current,
                                            const PlatformSnapshot &snapshot, const TaskContext &task,
                                            int timeoutMs = 750);
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::DeviceEchoResult)
