#pragma once
#include "domain/WorkspaceFingerprint.h"
#include "platform/base/PlatformCoordinator.h"
namespace netraxis {
class NetworkFingerprintBuilder final {
  public:
    static Result<QVector<NetworkFingerprint>> build(const PlatformSnapshot &snapshot,
                                                     const QDateTime &now = QDateTime::currentDateTimeUtc());
};
} // namespace netraxis
