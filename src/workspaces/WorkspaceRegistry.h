#pragma once
#include "storage/CoreRepository.h"
namespace netraxis {
struct WorkspaceProfile {
    NetworkWorkspace workspace;
    QVector<NetworkFingerprint> networks;
};
class WorkspaceRegistry final {
  public:
    explicit WorkspaceRegistry(CoreRepository &repository) : repository_(repository) {}
    Result<QVector<WorkspaceProfile>> profiles();
    Result<NetworkWorkspace> create(const QString &name, const QString &description = {},
                                    WorkspacePolicy policy = WorkspacePolicy::RecognizeWhenConfident,
                                    bool enabled = true);
    Status update(NetworkWorkspace workspace);
    Status remove(const QUuid &id);
    Status remember(const QUuid &workspace, const NetworkFingerprint &fingerprint);

  private:
    CoreRepository &repository_;
};
} // namespace netraxis
