#pragma once
#include "RouterAdapter.h"
namespace netraxis {
enum class AdapterOperation { Identity, Authenticate, List, Read, Write, Probe };
enum class AdapterFailure {
    None,
    Unsupported,
    InvalidRequest,
    AuthenticationRequired,
    PermissionDenied,
    Timeout,
    Network,
    Tls,
    Cancelled,
    Conflict,
    SchemaMismatch,
    Internal
};
struct AdapterOperationResult {
    QUuid operationId, routerId;
    QString adapterId;
    AdapterOperation operation = AdapterOperation::Probe;
    QDateTime startedAt, completedAt;
    double elapsedMs = 0;
    AdapterFailure failure = AdapterFailure::None;
    bool retryable = false;
    int httpStatus = 0;
    QString message, diagnosticCode;
    std::optional<RouterProbeReport> report;
    Status validate() const;
};
AdapterFailure classifyAdapterError(const Error &error);
QString adapterFailureName(AdapterFailure failure);
AdapterOperationResult describeAdapterFailure(const RouterProfile &router, AdapterOperation operation,
                                              const Error &error, const QDateTime &startedAt,
                                              double elapsedMs);
AdapterOperationResult describeProbeResult(const RouterCall &call, const Result<RouterProbeReport> &result,
                                           const QDateTime &startedAt, double elapsedMs);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::AdapterOperationResult)
