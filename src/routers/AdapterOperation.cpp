#include "AdapterOperation.h"
#include <QRegularExpression>
#include <cmath>
#include <algorithm>
namespace netraxis {
AdapterFailure classifyAdapterError(const Error &error) {
    if (error.component == "router_tls")
        return AdapterFailure::Tls;
    if (error.component == "router_schema")
        return AdapterFailure::SchemaMismatch;
    switch (error.code) {
    case ErrorCode::InvalidInput:
        return AdapterFailure::InvalidRequest;
    case ErrorCode::Unsupported:
        return AdapterFailure::Unsupported;
    case ErrorCode::PermissionDenied:
        return AdapterFailure::PermissionDenied;
    case ErrorCode::Authentication:
        return AdapterFailure::AuthenticationRequired;
    case ErrorCode::Timeout:
        return AdapterFailure::Timeout;
    case ErrorCode::Network:
        return AdapterFailure::Network;
    case ErrorCode::Cancelled:
        return AdapterFailure::Cancelled;
    case ErrorCode::Conflict:
        return AdapterFailure::Conflict;
    case ErrorCode::CorruptData:
        return AdapterFailure::SchemaMismatch;
    case ErrorCode::Storage:
    case ErrorCode::Internal:
        return AdapterFailure::Internal;
    }
    return AdapterFailure::Internal;
}
QString adapterFailureName(AdapterFailure failure) {
    switch (failure) {
    case AdapterFailure::None:
        return "Completed";
    case AdapterFailure::Unsupported:
        return "Unsupported operation";
    case AdapterFailure::InvalidRequest:
        return "Invalid diagnostic request";
    case AdapterFailure::AuthenticationRequired:
        return "Router authentication required";
    case AdapterFailure::PermissionDenied:
        return "Router permission denied";
    case AdapterFailure::Timeout:
        return "Router diagnostic timed out";
    case AdapterFailure::Network:
        return "Router connection failed";
    case AdapterFailure::Tls:
        return "Router TLS verification failed";
    case AdapterFailure::Cancelled:
        return "Router diagnostic cancelled";
    case AdapterFailure::Conflict:
        return "Router context changed or endpoint redirected";
    case AdapterFailure::SchemaMismatch:
        return "Adapter schema or reported data mismatch";
    case AdapterFailure::Internal:
        return "Adapter operation failed";
    }
    return "Adapter operation failed";
}
Status AdapterOperationResult::validate() const {
    if (operationId.isNull() || routerId.isNull() || adapterId.isEmpty() || adapterId.size() > 64 ||
        int(operation) < 0 || int(operation) > int(AdapterOperation::Probe) || int(failure) < 0 ||
        int(failure) > int(AdapterFailure::Internal) || !startedAt.isValid() || !completedAt.isValid() ||
        !std::isfinite(elapsedMs) || elapsedMs < 0 || elapsedMs > 120000 || httpStatus < 0 ||
        httpStatus > 599 || message.size() > 2048 || diagnosticCode.size() > 64 ||
        (failure == AdapterFailure::None && operation == AdapterOperation::Probe && !report))
        return Status::failure(
            {ErrorCode::InvalidInput, "Invalid structured adapter result.", false, "router_operation"});
    if (report)
        return report->validate(routerId);
    return success();
}
AdapterOperationResult describeAdapterFailure(const RouterProfile &router, AdapterOperation operation,
                                              const Error &error, const QDateTime &startedAt,
                                              double elapsedMs) {
    AdapterOperationResult result;
    result.operationId = QUuid::createUuid();
    result.routerId = router.id;
    result.adapterId = router.adapterId;
    result.operation = operation;
    result.startedAt = startedAt;
    result.completedAt = QDateTime::currentDateTimeUtc();
    result.elapsedMs = elapsedMs;
    result.failure = classifyAdapterError(error);
    result.retryable = error.retryable;
    // Adapter error bodies may contain credentials or device-controlled content. Expose fixed labels only.
    result.message = adapterFailureName(result.failure);
    static const QRegularExpression safeCode("^[a-z_]{1,64}$");
    result.diagnosticCode = safeCode.match(error.component).hasMatch() ? error.component : "router_adapter";
    return result;
}
AdapterOperationResult describeProbeResult(const RouterCall &call, const Result<RouterProbeReport> &probe,
                                           const QDateTime &startedAt, double elapsedMs) {
    if (!probe)
        return describeAdapterFailure(call.profile, AdapterOperation::Probe, probe.error(), startedAt,
                                      elapsedMs);
    auto valid = probe.value().validate(call.profile.id);
    if (!valid)
        return describeAdapterFailure(call.profile, AdapterOperation::Probe, valid.error(), startedAt,
                                      elapsedMs);
    AdapterOperationResult result;
    result.operationId = QUuid::createUuid();
    result.routerId = call.profile.id;
    result.adapterId = call.profile.adapterId;
    result.startedAt = startedAt;
    result.completedAt = QDateTime::currentDateTimeUtc();
    result.elapsedMs = elapsedMs;
    result.httpStatus = probe.value().httpStatus;
    result.report = probe.value();
    result.diagnosticCode = "router_probe";
    const bool allUnsupported = std::all_of(
        probe.value().capabilities.begin(), probe.value().capabilities.end(), [](const auto &feature) {
            return feature.state.availability == Availability::Unsupported && !feature.canRead &&
                   !feature.canWrite;
        });
    if (allUnsupported && !probe.value().identity.evidence)
        result.failure = AdapterFailure::Unsupported;
    else if (result.httpStatus == 401)
        result.failure = AdapterFailure::AuthenticationRequired;
    else if (result.httpStatus == 403)
        result.failure = AdapterFailure::PermissionDenied;
    else if (result.httpStatus >= 300 && result.httpStatus < 400)
        result.failure = AdapterFailure::Conflict;
    else if (result.httpStatus >= 400)
        result.failure = AdapterFailure::Network;
    result.retryable = result.failure == AdapterFailure::Network || result.failure == AdapterFailure::Timeout;
    result.message = adapterFailureName(result.failure);
    if (result.httpStatus)
        result.message += " (HTTP " + QString::number(result.httpStatus) + ")";
    return result;
}
} // namespace netraxis
