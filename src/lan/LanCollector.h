#pragma once
#include "LanAccess.h"
#include "domain/LanModels.h"
namespace netraxis {
struct LanCollection {
    WorkspaceContext context;
    LanScope scope;
    QDateTime capturedAt;
    QVector<LanDeviceObservation> devices;
    FeatureState state;
    QStringList limitations;
};
Result<LanCollection> normalizeDeviceIdentities(LanCollection collection);
class LanCollector final {
  public:
    static Result<LanCollection> collect(const PlatformSnapshot &snapshot, const LanPermit &permit,
                                         const WorkspaceContext &current, const TaskContext &context);
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::LanCollection)
