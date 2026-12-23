#include "RouterProbe.h"
#include "RouterHttpClient.h"
#include "ManagementEndpoint.h"
#include <QElapsedTimer>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QTimer>
#include <chrono>
namespace netraxis {
Result<EndpointObservation> observeConfiguredEndpoint(const RouterCall &call, const TaskContext &task) {
    RouterHttpRequest request;
    request.url = call.profile.endpoint;
    request.maximumReplyBytes = 16384;
    request.allowTruncatedBody = true;
    NativeRouterHttpClient client;
    auto response = client.exchange(call, request, task);
    if (!response)
        return Result<EndpointObservation>::failure(response.error());
    const auto &value = response.value();
    return Result<EndpointObservation>::success({value.observedAt, value.status, value.elapsedMs,
                                                 call.profile.endpoint.scheme(), value.peerCertificateSha256,
                                                 value.truncated});
}
Result<RouterProbeReport> runRouterProbe(const RouterAdapterHandle &handle, const RouterCall &call,
                                         const TaskContext &task) {
    auto ready = validateRouterCall(call);
    if (!ready)
        return Result<RouterProbeReport>::failure(ready.error());
    if (!handle.adapter || !handle.gate)
        return Result<RouterProbeReport>::failure(
            {ErrorCode::InvalidInput, "The adapter handle is unavailable.", false, "router_probe"});
    auto descriptor = handle.adapter->descriptor();
    if (descriptor.id != call.profile.adapterId ||
        !descriptor.protocols.contains(call.profile.endpoint.scheme()))
        return Result<RouterProbeReport>::failure(
            {ErrorCode::Conflict, "The selected adapter does not match this router or management protocol.",
             false, "router_probe"});
    std::unique_lock<std::timed_mutex> gate(*handle.gate, std::defer_lock);
    while (!gate.try_lock_for(std::chrono::milliseconds(25))) {
        ready = task.check();
        if (!ready)
            return Result<RouterProbeReport>::failure(ready.error());
    }
    ready = task.check();
    if (!ready)
        return Result<RouterProbeReport>::failure(ready.error());
    auto report = handle.adapter->probe(call, task);
    if (!report)
        return report;
    ready = task.check();
    if (!ready)
        return Result<RouterProbeReport>::failure(ready.error());
    ready = report.value().validate(call.profile.id);
    if (!ready)
        return Result<RouterProbeReport>::failure(ready.error());
    const auto age = report.value().checkedAt.msecsTo(QDateTime::currentDateTimeUtc());
    if (age < 0 || age > 10000)
        return Result<RouterProbeReport>::failure(
            {ErrorCode::Conflict, "The adapter returned an expired probe report.", false, "router_probe"});
    auto &value = report.value();
    for (const auto &schema : value.schemas)
        if (schema.adapterId != descriptor.id)
            return Result<RouterProbeReport>::failure(
                {ErrorCode::Conflict, "The adapter returned another adapter's settings schema.", false,
                 "router_probe"});
    for (auto kind : routerCapabilityKinds()) {
        auto found = std::find_if(value.capabilities.cbegin(), value.capabilities.cend(),
                                  [&](const auto &capability) { return capability.kind == kind; });
        if (found == value.capabilities.cend()) {
            RouterCapability unknown;
            unknown.kind = kind;
            unknown.state.reason = "The adapter did not report this feature.";
            value.capabilities.push_back(unknown);
        }
        auto metadata = std::find_if(value.metadata.cbegin(), value.metadata.cend(),
                                     [&](const auto &item) { return item.kind == kind; });
        if (metadata == value.metadata.cend()) {
            CapabilityMetadata defaults;
            defaults.kind = kind;
            value.metadata.push_back(defaults);
        }
    }
    CapabilityEnvironment environment{value.identity.operatingSystem,
                                      value.identity.protocol,
                                      value.identity.operatingSystemVersion,
                                      value.authenticated,
                                      value.administrator,
                                      {}};
    for (int pass = 0; pass < value.capabilities.size(); ++pass)
        for (const auto &capability : value.capabilities) {
            auto metadata = std::find_if(value.metadata.cbegin(), value.metadata.cend(),
                                         [&](const auto &item) { return item.kind == capability.kind; });
            auto effective = effectiveCapability(capability, *metadata, environment);
            if ((effective.canRead || effective.canWrite) &&
                (effective.state.availability == Availability::Supported ||
                 effective.state.availability == Availability::ReadOnly))
                environment.available.insert(capability.kind);
        }
    for (auto &capability : value.capabilities) {
        auto metadata = std::find_if(value.metadata.cbegin(), value.metadata.cend(),
                                     [&](const auto &item) { return item.kind == capability.kind; });
        capability = effectiveCapability(capability, *metadata, environment);
    }
    return report;
}
} // namespace netraxis
