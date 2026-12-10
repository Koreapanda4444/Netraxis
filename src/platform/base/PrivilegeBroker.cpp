#include "PrivilegeBroker.h"
#include <QCryptographicHash>
#include <QDataStream>
#include <QIODevice>
namespace netraxis {
namespace {
Status denied(const QString &message) {
    return Status::failure({ErrorCode::PermissionDenied, message, false, "authorization"});
}
} // namespace
Result<QByteArray> changeFingerprint(const PlatformChange &change) {
    auto valid = change.validate();
    if (!valid)
        return Result<QByteArray>::failure(valid.error());
    QByteArray bytes;
    QDataStream out(&bytes, QIODevice::WriteOnly);
    out.setVersion(QDataStream::Qt_6_0);
    out << quint32(1) << change.id << change.targetHost << qint32(change.feature())
        << change.interfaceNativeId();
    std::visit(
        [&](const auto &v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, AddressConfiguration>) {
                out << qint32(v.addresses.size());
                for (const auto &a : v.addresses)
                    out << a.address->text() << qint32(a.prefix) << qint32(a.origin)
                        << a.preferredUntil.toUTC() << a.validUntil.toUTC();
            } else if constexpr (std::is_same_v<T, RouteConfiguration>) {
                out << qint32(v.routes.size());
                for (const auto &r : v.routes) {
                    out << r.id << r.interfaceId << r.destination->text() << bool(r.gateway);
                    if (r.gateway)
                        out << r.gateway->text();
                    out << bool(r.metric);
                    if (r.metric)
                        out << *r.metric;
                    out << r.nativeTable;
                }
            } else if constexpr(std::is_same_v<T, FirewallSettings>){
                out<<v.ownerId<<qint32(v.rules.size());for(const auto &r:v.rules){out<<r.id<<r.ownerId<<r.name<<qint32(r.action)<<qint32(r.direction)<<bool(r.transport);if(r.transport)out<<qint32(*r.transport);out<<r.ports<<qint32(r.peers.size());for(const auto &peer:r.peers)out<<peer.text();}
            } else {
                out << qint32(v.servers.size());
                for (const auto &server : v.servers)
                    out << server.text();
                out << v.searchDomains << v.useAutomatic.value_or(v.servers.isEmpty());
            }
        },
        change.value);
    if (out.status() != QDataStream::Ok)
        return Result<QByteArray>::failure(
            {ErrorCode::Internal, "Cannot encode the approval request.", false, "authorization"});
    return Result<QByteArray>::success(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256));
}
Result<PrivilegeReview> PrivilegeBroker::review(const PlatformChange &change,
                                                const INetworkPlatform &platform) const {
    auto digest = changeFingerprint(change);
    if (!digest)
        return Result<PrivilegeReview>::failure(digest.error());
    if (change.targetHost != platform.descriptor().hostIdentity)
        return Result<PrivilegeReview>::failure(
            {ErrorCode::PermissionDenied, "The request targets another host.", false, "authorization"});
    auto capability =
        evaluateCapability(change.feature(), platform.featureState(change.feature()), currentPermissions());
    return Result<PrivilegeReview>::success({capability, digest.value(),
                                             platformFeatureName(change.feature()) + " on interface " +
                                                 change.interfaceNativeId() +
                                                 ". Network connectivity may be interrupted."});
}
Result<PrivilegePermit> PrivilegeBroker::authorize(const PlatformChange &change,
                                                   const INetworkPlatform &platform, bool confirmed,
                                                   int lifetimeMs) const {
    auto reviewed = review(change, platform);
    if (!reviewed)
        return Result<PrivilegePermit>::failure(reviewed.error());
    if (!confirmed)
        return Result<PrivilegePermit>::failure(
            {ErrorCode::PermissionDenied, "Explicit user approval is required.", false, "authorization"});
    if (lifetimeMs < 1 || lifetimeMs > 60000)
        return Result<PrivilegePermit>::failure(
            {ErrorCode::InvalidInput, "Invalid approval lifetime.", false, "authorization"});
    if (!reviewed.value().capability.canWrite) {
        auto state = reviewed.value().capability.state;
        return Result<PrivilegePermit>::failure(
            {state.availability == Availability::Unsupported || state.availability == Availability::ReadOnly
                 ? ErrorCode::Unsupported
                 : ErrorCode::PermissionDenied,
             state.reason, false, "authorization"});
    }
    auto grant = std::make_shared<PrivilegePermit::Grant>();
    grant->fingerprint = reviewed.value().fingerprint;
    grant->host = change.targetHost;
    grant->expiry = QDeadlineTimer(lifetimeMs);
    return Result<PrivilegePermit>::success(PrivilegePermit(grant));
}
Status PrivilegePermit::check(const PlatformChange &change, const QString &host) const {
    if (!grant_ || grant_->consumed.load() || grant_->expiry.hasExpired())
        return denied("The approval is expired or already used.");
    auto digest = changeFingerprint(change);
    if (!digest)
        return Status::failure(digest.error());
    if (host != grant_->host || change.targetHost != host || digest.value() != grant_->fingerprint)
        return denied("The approved target or request no longer matches.");
    return success();
}
Status PrivilegePermit::consume(const PlatformChange &change, const QString &host) const {
    auto valid = check(change, host);
    if (!valid)
        return valid;
    bool expected = false;
    if (!grant_->consumed.compare_exchange_strong(expected, true))
        return denied("The approval was already consumed.");
    return success();
}
} // namespace netraxis
