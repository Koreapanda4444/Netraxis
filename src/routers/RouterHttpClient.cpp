#include "RouterHttpClient.h"
#include <QEventLoop>
#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QHostInfo>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkInterface>
#include <QRegularExpression>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QTimer>
namespace netraxis {
namespace {
Error invalid(const QString &reason) { return {ErrorCode::InvalidInput, reason, false, "router_transport"}; }
Result<IpAddress> resolve(const RouterCall &call, const TaskContext &task) {
    auto numeric = IpAddress::parse(call.profile.endpoint.host());
    if (numeric)
        return selectScopedRouterAddress(call, {numeric.value().native()});
    QHostInfo result;
    QEventLoop loop;
    QTimer timer;
    bool complete = false;
    std::optional<Error> failure;
    auto bounded = task.bounded(2000);
    const auto lookup =
        QHostInfo::lookupHost(call.profile.endpoint.host(), &loop, [&](const QHostInfo &info) {
            result = info;
            complete = true;
            loop.quit();
        });
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        auto ready = bounded.check();
        if (!ready) {
            failure = ready.error();
            loop.quit();
        }
    });
    timer.start(25);
    if (!complete)
        loop.exec();
    timer.stop();
    if (failure) {
        QHostInfo::abortHostLookup(lookup);
        return Result<IpAddress>::failure(*failure);
    }
    if (result.error() != QHostInfo::NoError)
        return Result<IpAddress>::failure({ErrorCode::Network,
                                           "The registered router name could not be resolved.", true,
                                           "router_transport"});
    return selectScopedRouterAddress(call, result.addresses());
}
} // namespace
Status validateRouterHttpRequest(const RouterCall &call, const RouterHttpRequest &request) {
    auto valid = validateRouterCall(call);
    if (!valid)
        return valid;
    const auto policy = call.access ? *call.access : RouterAccessPolicy{};
    if (!call.approvedPeerCertificateSha256.isEmpty() &&
        (call.approvedPeerCertificateSha256.size() != 64 ||
         QByteArray::fromHex(call.approvedPeerCertificateSha256).toHex() !=
             call.approvedPeerCertificateSha256))
        return Status::failure(invalid("The approved TLS peer identity is invalid."));
    valid = policy.validate();
    if (!valid)
        return valid;
    if (!request.url.isValid() || request.url.host() != call.profile.endpoint.host() ||
        request.url.scheme() != call.profile.endpoint.scheme() ||
        request.url.port(request.url.scheme() == "https" ? 443 : 80) !=
            call.profile.endpoint.port(call.profile.endpoint.scheme() == "https" ? 443 : 80) ||
        !request.url.userInfo().isEmpty() || request.url.hasQuery() || request.url.hasFragment() ||
        request.url.toEncoded().size() > 4096 || (request.method != "GET" && request.method != "POST") ||
        request.body.size() > 1048576 || request.maximumReplyBytes < 1 ||
        request.maximumReplyBytes > 1048576 || request.headers.size() > 32)
        return Status::failure(invalid(
            "The request must remain within the explicitly registered router origin and response limits."));
    if (request.credentialBearing && request.url.scheme() == "http" &&
        (!call.profile.plaintextAcknowledged || !policy.allowHttpCredentials))
        return Status::failure(
            {ErrorCode::PermissionDenied,
             "Sending router credentials over HTTP requires a separate explicit acknowledgement.", false,
             "router_http_credentials"});
    static const QRegularExpression token("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$");
    for (auto it = request.headers.cbegin(); it != request.headers.cend(); ++it) {
        auto lower = it.key().toLower();
        if (!token.match(QString::fromLatin1(it.key())).hasMatch() || it.value().size() > 8192 ||
            it.value().contains('\r') || it.value().contains('\n') || it.value().contains('\0') ||
            lower == "host" || lower == "content-length" ||
            (!request.credentialBearing && (lower == "authorization" || lower == "cookie")))
            return Status::failure(
                invalid("The router request contains an invalid or unclassified credential header."));
    }
    return success();
}
Result<IpAddress> selectScopedRouterAddress(const RouterCall &call, const QList<QHostAddress> &addresses) {
    if (addresses.size() > 32)
        return Result<IpAddress>::failure(invalid("The router name returned too many addresses."));
    for (auto address : addresses) {
        if (address.isLinkLocal() && address.protocol() == QAbstractSocket::IPv6Protocol) {
            const auto scope = address.scopeId();
            const auto index = call.permit.scope().nativeInterfaceId;
            if (!scope.isEmpty() && scope != index &&
                scope != QNetworkInterface::interfaceFromIndex(index.toUInt()).name())
                continue;
            address.setScopeId(index);
        }
        auto value = IpAddress::parse(address.toString());
        if (value && call.permit.scope().contains(value.value()))
            return value;
    }
    return Result<IpAddress>::failure(
        {ErrorCode::Conflict, "No resolved router address is inside the currently authorized LAN subnet.",
         false, "router_transport"});
}
Result<RouterHttpResponse> NativeRouterHttpClient::exchange(const RouterCall &call,
                                                            const RouterHttpRequest &input,
                                                            const TaskContext &task) {
    auto valid = validateRouterHttpRequest(call, input);
    if (!valid)
        return Result<RouterHttpResponse>::failure(valid.error());
    const auto policy = call.access ? *call.access : RouterAccessPolicy{};
    auto bounded = task.bounded(policy.timeoutMs);
    QElapsedTimer elapsed;
    elapsed.start();
    auto address = resolve(call, bounded);
    if (!address)
        return Result<RouterHttpResponse>::failure(address.error());
    valid = bounded.check();
    if (!valid)
        return Result<RouterHttpResponse>::failure(valid.error());
    QUrl destination = input.url;
    destination.setHost(address.value().text());
    QNetworkAccessManager manager;
    manager.setProxy(QNetworkProxy::NoProxy);
    QNetworkRequest request(destination);
    request.setPeerVerifyName(input.url.host());
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    request.setRawHeader("Host", input.url.authority().toUtf8());
    request.setRawHeader("User-Agent", "Netraxis/0.1");
    request.setTransferTimeout(0);
    request.setDecompressedSafetyCheckThreshold(65536);
    for (auto it = input.headers.cbegin(); it != input.headers.cend(); ++it)
        request.setRawHeader(it.key(), it.value());
    auto tls = QSslConfiguration::defaultConfiguration();
    tls.setProtocol(QSsl::TlsV1_2OrLater);
    tls.setPeerVerifyMode(QSslSocket::VerifyPeer);
    if (!policy.customCaPem.isEmpty()) {
        auto certificates = tls.caCertificates();
        certificates += QSslCertificate::fromData(policy.customCaPem, QSsl::Pem);
        tls.setCaCertificates(certificates);
    }
    request.setSslConfiguration(tls);
    auto *reply = input.method == "GET" ? manager.get(request) : manager.post(request, input.body);
    reply->setReadBufferSize(qMin(input.maximumReplyBytes + 1, 65536));
    QEventLoop loop;
    QTimer watchdog;
    std::optional<Error> failure;
    RouterHttpResponse output;
    auto abort = [&](const Error &error) {
        if (!failure)
            failure = error;
        reply->abort();
    };
    QObject::connect(reply, &QNetworkReply::encrypted, &loop, [&] {
        output.peerCertificateSha256 =
            reply->sslConfiguration().peerCertificate().digest(QCryptographicHash::Sha256).toHex();
        if ((!policy.pinnedCertificateSha256.isEmpty() &&
             output.peerCertificateSha256 != policy.pinnedCertificateSha256) ||
            (!call.approvedPeerCertificateSha256.isEmpty() &&
             output.peerCertificateSha256 != call.approvedPeerCertificateSha256))
            abort({ErrorCode::Authentication,
                   "The router certificate differs from the approved certificate. Credentials were not "
                   "authorized for this connection.",
                   false, "router_tls"});
    });
    QObject::connect(reply, &QNetworkReply::sslErrors, &loop, [&](const auto &) {
        abort(
            {ErrorCode::Network,
             "Router TLS certificate verification failed. Review the configured hostname and trust anchors.",
             false, "router_tls"});
    });
    QObject::connect(reply, &QNetworkReply::metaDataChanged, &loop, [&] {
        qint64 bytes = 0;
        const auto headers = reply->rawHeaderPairs();
        for (const auto &header : headers)
            bytes += header.first.size() + header.second.size();
        if (headers.size() > 128 || bytes > 16384)
            abort(invalid("The router response headers exceed the configured limit."));
    });
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, [&] {
        while (reply->bytesAvailable() > 0) {
            const auto part =
                reply->read(qMin<qint64>(4096, input.maximumReplyBytes + 1 - output.body.size()));
            output.body += part;
            if (output.body.size() > input.maximumReplyBytes) {
                if (input.allowTruncatedBody) {
                    output.body.truncate(input.maximumReplyBytes);
                    output.truncated = true;
                    reply->abort();
                } else
                    abort(invalid("The router response exceeds the configured size limit."));
                break;
            }
        }
    });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&watchdog, &QTimer::timeout, &loop, [&] {
        auto state = bounded.check();
        if (!state)
            abort(state.error());
    });
    watchdog.start(25);
    if (!reply->isFinished())
        loop.exec();
    watchdog.stop();
    valid = bounded.check();
    if (!valid && !failure)
        failure = valid.error();
    output.status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (!failure && reply->error() == QNetworkReply::SslHandshakeFailedError)
        failure = Error{ErrorCode::Network, "Router TLS negotiation failed.", false, "router_tls"};
    if (!failure && output.status >= 300 && output.status < 400)
        failure =
            Error{ErrorCode::Conflict,
                  "The router redirected the request. Register the final management endpoint explicitly.",
                  false, "router_transport"};
    if (!failure && (output.status == 0 ||
                     (!output.truncated && output.status < 400 && reply->error() != QNetworkReply::NoError)))
        failure =
            Error{ErrorCode::Network, "The router connection ended without a complete verified response.",
                  true, "router_transport"};
    if (!failure && input.url.scheme() == "https" && output.peerCertificateSha256.isEmpty())
        failure =
            Error{ErrorCode::Network, "The router TLS peer identity was not observed.", false, "router_tls"};
    if (failure)
        return Result<RouterHttpResponse>::failure(*failure);
    output.observedAt = QDateTime::currentDateTimeUtc();
    output.elapsedMs = double(elapsed.elapsed());
    return Result<RouterHttpResponse>::success(std::move(output));
}
} // namespace netraxis
