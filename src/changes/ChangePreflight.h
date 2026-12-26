#pragma once
#include "NetworkChangePlan.h"
namespace netraxis {
struct StepInspection {
    ChangeTarget target;
    QJsonObject actual;
    bool rightsGranted = false, connected = false, capabilityVerified = false, conflictFree = false,
         ownershipMatched = false;
    QVector<Evidence> evidence;
    QStringList limitations;
};
class IChangeBackend {
  public:
    virtual ~IChangeBackend() = default;
    virtual Result<WorkspaceContext> currentContext() const = 0;
    virtual Result<PreparedChangeStep> prepare(const PlannedSetting &, const TaskContext &) = 0;
    virtual Result<StepInspection> inspect(const PreparedChangeStep &, const TaskContext &) = 0;
};
struct StepPreflight {
    QUuid stepId;
    bool ready = false;
    QStringList failures, warnings;
    QVector<Evidence> evidence;
};
struct PreflightReport {
    QUuid planId;
    QByteArray planDigest;
    WorkspaceContext context;
    QDateTime checkedAt;
    QVector<StepPreflight> steps;
    QStringList failures;
    bool ready() const;
};
bool sameChangeContext(const WorkspaceContext &, const WorkspaceContext &);
StepPreflight inspectChangeStep(const PreparedChangeStep &, IChangeBackend &, const TaskContext &);
PreflightReport runChangePreflight(const NetworkChangePlan &, IChangeBackend &, const TaskContext &);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::PreflightReport)
