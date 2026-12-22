#include "RouterProbe.h"
#include "ManagementEndpoint.h"
#include <QElapsedTimer>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QTimer>
#include <chrono>
namespace netraxis {
Result<EndpointObservation> observeConfiguredEndpoint(const QUrl &endpoint, const TaskContext &task) {
    auto ready = task.check();
    if (!ready)
        return Result<EndpointObservation>::failure(ready.error());
    if (!validManagementEndpoint(endpoint, true))
        return Result<EndpointObservation>::failure(
            {ErrorCode::InvalidInput, "Invalid configured router endpoint.", false, "router_transport"});
    QNetworkAccessManager manager;
    manager.setProxy(QNetworkProxy::NoProxy);
    QNetworkRequest request(endpoint);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    request.setRawHeader("User-Agent", "Netraxis/0.1");
    request.setRawHeader("Accept", "*/*");
    auto bounded = task.bounded(3000);
    // One deadline owner avoids treating Qt transfer aborts as generic network failures.
    request.setTransferTimeout(0);
    QElapsedTimer elapsed;
    elapsed.start();
    auto *reply = manager.get(request);
    QEventLoop loop;
    QTimer watchdog;
    std::optional<Error> failure;
    qint64 received = 0;
    auto abort = [&](const Error &error) {
        if (!failure)
            failure = error;
        reply->abort();
    };
    QObject::connect(reply, &QNetworkReply::metaDataChanged, &loop, [&] {
        qint64 headerBytes = 0;
        const auto headers = reply->rawHeaderPairs();
        for (const auto &header : headers)
            headerBytes += header.first.size() + header.second.size();
        if (headers.size() > 128 || headerBytes > 16384)
            abort({ErrorCode::InvalidInput, "The endpoint response headers exceed the diagnostic limit.",
                   false, "router_transport"});
    });
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, [&] {
        while (reply->bytesAvailable() > 0) {
            received += reply->read(4096).size();
            if (received > 16384) {
                abort({ErrorCode::InvalidInput, "The endpoint response exceeds the diagnostic limit.", false,
                       "router_transport"});
                break;
            }
        }
    });
    QObject::connect(reply, &QNetworkReply::sslErrors, &loop, [&](const auto &) {
        abort({ErrorCode::Network, "TLS certificate verification failed for this router endpoint.", false,
               "router_tls"});
    });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&watchdog, &QTimer::timeout, &loop, [&] {
        auto valid = bounded.check();
        if (!valid)
            abort(valid.error());
    });
    watchdog.start(25);
    if (!reply->isFinished())
        loop.exec();
    watchdog.stop();
    auto valid = bounded.check();
    if (!valid && !failure)
        failure = valid.error();
    int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (!failure && reply->error() == QNetworkReply::TimeoutError)
        failure = Error{ErrorCode::Timeout, "The configured endpoint diagnostic timed out.", true,
                        "router_transport"};
    if (!failure && reply->error() == QNetworkReply::SslHandshakeFailedError)
        failure = Error{ErrorCode::Network, "TLS negotiation failed for this router endpoint.", false,
                        "router_tls"};
    if (!failure && status == 0)
        failure = Error{ErrorCode::Network, "The configured endpoint did not return an HTTP response.", true,
                        "router_transport"};
    if (!failure && reply->error() != QNetworkReply::NoError && status < 400)
        failure = Error{ErrorCode::Network,
                        "The configured endpoint connection ended before the response completed.", true,
                        "router_transport"};
    if (failure)
        return Result<EndpointObservation>::failure(*failure);
    return Result<EndpointObservation>::success(
        {QDateTime::currentDateTimeUtc(), status, double(elapsed.elapsed()), endpoint.scheme()});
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
