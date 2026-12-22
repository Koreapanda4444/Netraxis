#pragma once
#include "AdapterRegistry.h"
namespace netraxis {
struct EndpointObservation {
    QDateTime checkedAt;
    int httpStatus = 0;
    double elapsedMs = 0;
    QString protocol;
};
// Reads only the exact configured URL. It never follows redirects, supplies credentials,
// changes configuration, parses a management page, or enumerates paths or ports.
Result<EndpointObservation> observeConfiguredEndpoint(const QUrl &endpoint, const TaskContext &task);
Result<RouterProbeReport> runRouterProbe(const RouterAdapterHandle &handle, const RouterCall &call,
                                         const TaskContext &task);
} // namespace netraxis
