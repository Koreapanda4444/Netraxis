#pragma once
#include "ChangeApproval.h"
namespace netraxis {
enum class ChangeStepState {
    Planned,
    InFlight,
    Applied,
    Verified,
    Failed,
    Uncertain,
    Compensating,
    Compensated,
    CompensationFailed,
    Skipped
};
enum class ChangeRunState { Blocked, Running, Completed, Partial, Uncertain, Recovered, RecoveryFailed };
struct ChangeStepExecution {
    QUuid stepId;
    int ordinal = 0;
    ChangeStepState state = ChangeStepState::Planned;
    QDateTime startedAt, completedAt;
    QVector<Evidence> evidence;
    std::optional<Error> error;
};
struct ChangeExecution {
    QUuid planId, publicationId;
    ChangeRunState state = ChangeRunState::Blocked;
    QDateTime startedAt, completedAt;
    QVector<ChangeStepExecution> steps;
    std::optional<Error> error;
};
class IChangeExecutionBackend : public IChangeBackend {
  public:
    virtual Status apply(const PreparedChangeStep &, const TaskContext &) = 0;
};
class IChangeJournal {
  public:
    virtual ~IChangeJournal() = default;
    virtual Status start(const NetworkChangePlan &) = 0;
    virtual Status record(const QUuid &planId, const ChangeStepExecution &) = 0;
    virtual Status finish(const ChangeExecution &) = 0;
};
ChangeExecution executeChangePlan(const NetworkChangePlan &, const ChangeApproval &,
                                  IChangeExecutionBackend &, IChangeJournal &, const TaskContext &);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::ChangeExecution)
