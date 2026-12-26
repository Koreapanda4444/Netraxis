#pragma once
#include "NativeChangeBackend.h"
#include "RecoveryVerification.h"
namespace netraxis {
enum class ServiceWorkflowMode { Publish, Close, Recover };
struct ServiceWorkflowRequest {
    ServiceWorkflowMode mode = ServiceWorkflowMode::Publish;
    QString databasePath;
    QUuid runtimeSession, publicationId, recoveryRunId;
    WorkspaceContext context;
    ServicePublishIntent intent;
    QVector<RouterProfile> profiles;
    QMap<QUuid, ChangeRouterEndpoint> routers;
    std::optional<PublicIpObservation> publicIp;
    std::shared_ptr<std::atomic_bool> alive;
};
struct PreparedServiceWorkflow {
    ServiceWorkflowRequest request;
    std::optional<NetworkChangePlan> plan;
    PreflightReport preflight;
    ListeningService service;
    std::optional<RecoveryPreparation> recovery;
    QStringList messages;
    bool reconciled = false;
};
Result<PreparedServiceWorkflow> prepareServiceWorkflow(const ServiceWorkflowRequest &, const TaskContext &);
Result<ChangeExecution> executeServiceWorkflow(const PreparedServiceWorkflow &, const ChangeApproval &,
                                               const TaskContext &);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::PreparedServiceWorkflow)
