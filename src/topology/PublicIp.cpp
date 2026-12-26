#include "PublicIp.h"
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkProxy>
#include <QTimer>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput,
            "Choose an HTTPS observer without credentials, query or fragment that returns one public numeric "
            "address.",
            false, "public_ip"};
}
} // namespace
Status validatePublicIpEndpoint(const QUrl &u) {
    if (!u.isValid() || u.scheme() != "https" || u.host().isEmpty() || !u.userInfo().isEmpty() ||
        u.hasQuery() || u.hasFragment() || u.toEncoded().size() > 2048)
        return Status::failure(invalid());
    auto ip = IpAddress::parse(u.host());
    if (ip && classifyAddress(ip.value()) != AddressClass::PublicCandidate)
        return Status::failure(invalid());
    return success();
}
Status PublicIpObservation::validate() const {
    auto ip = IpAddress::parse(address);
    if (!validatePublicIpEndpoint(endpoint) || context.workspaceId.isNull() || context.generation == 0 ||
        context.environmentSignature.size() != 64 || !ip || ip.value().text() != address ||
        classifyAddress(ip.value()) != AddressClass::PublicCandidate || !evidence.validate() ||
        evidence.subjectId != context.workspaceId || evidence.kind != EvidenceKind::Observed ||
        selectedPathVerified)
        return Status::failure(invalid());
    return success();
}
Result<PublicIpObservation> parsePublicIpReply(const WorkspaceContext &context, const QUrl &url,
                                               const QByteArray &reply) {
    if (reply.size() > 128 || reply.contains('\0'))
        return Result<PublicIpObservation>::failure(invalid());
    auto ip = IpAddress::parse(QString::fromUtf8(reply).trimmed());
    if (!ip)
        return Result<PublicIpObservation>::failure(invalid());
    PublicIpObservation o;
    o.context = context;
    o.endpoint = url;
    o.address = ip.value().text();
    o.evidence.id = QUuid::createUuid();
    o.evidence.subjectId = context.workspaceId;
    o.evidence.kind = EvidenceKind::Observed;
    o.evidence.source = "HTTPS observer " + url.toString();
    o.evidence.authority = "Remote observer; OS-selected route, not interface-bound";
    o.evidence.observedAt = QDateTime::currentDateTimeUtc();
    o.evidence.validForMs = 60000;
    o.evidence.capability = Availability::ReadOnly;
    auto valid = o.validate();
    return valid ? Result<PublicIpObservation>::success(o)
                 : Result<PublicIpObservation>::failure(valid.error());
}
Result<PublicIpObservation> observePublicIp(const WorkspaceContext &context, const QUrl &url,
                                            const TaskContext &task) {
    auto valid = validatePublicIpEndpoint(url);
    if (!valid)
        return Result<PublicIpObservation>::failure(valid.error());
    auto bounded = task.bounded(10000);
    valid = bounded.check();
    if (!valid)
        return Result<PublicIpObservation>::failure(valid.error());
    QNetworkAccessManager manager;
    manager.setProxy(QNetworkProxy::NoProxy);
    QNetworkRequest request(url);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
    request.setRawHeader("Accept", "text/plain");
    request.setRawHeader("User-Agent", "Netraxis");
    auto *reply = manager.get(request);
    reply->setReadBufferSize(129);
    QEventLoop loop;
    QTimer timer;
    QByteArray data;
    std::optional<Error> error;
    QObject::connect(reply, &QNetworkReply::readyRead, &loop, [&] {
        data += reply->readAll();
        if (data.size() > 128) {
            error = invalid();
            reply->abort();
        }
    });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        auto check = bounded.check();
        if (!check) {
            error = check.error();
            reply->abort();
            loop.quit();
        }
    });
    timer.start(25);
    if (!reply->isFinished())
        loop.exec();
    timer.stop();
    data += reply->readAll();
    auto code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    if (!error && (reply->error() != QNetworkReply::NoError || code != 200))
        error = Error{ErrorCode::Network,
                      "The HTTPS public IP observer did not return a successful direct response.", true,
                      "public_ip"};
    if (error)
        return Result<PublicIpObservation>::failure(*error);
    return parsePublicIpReply(context, url, data);
}
QString comparePublicIp(const PublicIpObservation &o, const RouterTopologyFacts &f) {
    if (!o.validate() || o.evidence.freshness() != Freshness::Fresh || !f.validate() || f.uplinks.size() != 1)
        return "Public observer or WAN report is stale, unavailable or ambiguous.";
    return o.address == f.uplinks[0].address.address
               ? "Observed public address matches the reported WAN. Internet ingress and selected-interface "
                 "identity remain unverified."
               : "Observed public address differs from the reported WAN. Upstream NAT, VPN, proxy or a "
                 "different egress path may explain it; this observer is not interface-bound.";
}
} // namespace netraxis
