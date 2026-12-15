#pragma once
#include "FingerprintScore.h"
#include "NetworkTransitionTracker.h"
#include "WorkspaceRegistry.h"
namespace netraxis {
enum class WorkspaceMatchKind { Unavailable, Unknown, Ambiguous, Recognized, Manual };
struct WorkspaceCandidate {
    QUuid workspaceId;
    QString name;
    FingerprintScore match;
    QByteArray networkDigest;
};
struct WorkspaceMatch {
    WorkspaceMatchKind kind = WorkspaceMatchKind::Unavailable;
    QUuid workspaceId;
    QString reason;
    QVector<WorkspaceCandidate> candidates;
};
class WorkspaceMatcher final {
  public:
    static WorkspaceMatch match(const NetworkEnvironment &environment,
                                const QVector<WorkspaceProfile> &profiles);
};
} // namespace netraxis
