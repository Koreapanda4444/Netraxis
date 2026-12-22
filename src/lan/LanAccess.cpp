#include "LanAccess.h"
#include <QCryptographicHash>
#include <QSet>
namespace netraxis {
namespace {
Error denied(const QString &message) { return {ErrorCode::Conflict, message, false, "lan_scope"}; }
} // namespace
Status LanScope::validate() const {
    if (interfaceId.isNull() || nativeInterfaceId.isEmpty() || nativeInterfaceId.size() > 1024 || !subnet ||
        subnet->prefix() == 0 || recordLimit < 16 || recordLimit > 1024 || intervalSeconds < 15 ||
        intervalSeconds > 300)
        return Status::failure(denied(
            "A current interface, directly connected prefix and bounded collection policy are required."));
    return success();
}
QString LanScope::key() const {
    return interfaceId.toString(QUuid::WithoutBraces) + "/" + (subnet ? subnet->text() : QString());
}
bool LanScope::contains(const IpAddress &address) const {
    if (!subnet || subnet->prefix() == 0 || !subnet->contains(address) || address.native().isNull() ||
        address.native().isMulticast() || address.native().isLoopback())
        return false;
    if (address.isV4() && subnet->prefix() <= 30) {
        auto ip = address.native().toIPv4Address();
        auto network = subnet->network().native().toIPv4Address();
        auto mask = 0xffffffffu << (32 - subnet->prefix());
        if (ip == network || ip == (network | ~mask))
            return false;
    }
    return true;
}
Status LanPermit::check(const WorkspaceContext &current) const {
    if (expires_.hasExpired() || current.workspaceId != context_.workspaceId ||
        current.environmentSignature != context_.environmentSignature)
        return Status::failure(
            denied("LAN authorization expired or the selected workspace/network changed."));
    return scope_.validate();
}
Result<QVector<LanScope>> LanAccess::scopes(const PlatformSnapshot &snapshot,
                                            const NetworkEnvironment &environment) {
    if (!environment.fresh() || !snapshot.interfaces.observations)
        return Result<QVector<LanScope>>::failure(
            denied("Fresh physical-network observations are required."));
    auto built = NetworkFingerprintBuilder::build(snapshot);
    if (!built)
        return Result<QVector<LanScope>>::failure(built.error());
    QStringList keys;
    for (const auto &network : built.value())
        keys << network.nativeInterfaceId + "/" + QString::fromLatin1(network.digest());
    keys.sort();
    auto signature = QCryptographicHash::hash(keys.join('\n').toUtf8(), QCryptographicHash::Sha256).toHex();
    if (signature != environment.signature)
        return Result<QVector<LanScope>>::failure(
            denied("The interface inventory belongs to another network observation."));
    QVector<LanScope> result;
    QSet<QString> seen;
    for (const auto &network : environment.networks)
        for (const auto &item : *snapshot.interfaces.observations)
            if (item.value.id == network.interfaceId && item.value.nativeId == network.nativeInterfaceId &&
                item.evidence.freshness() == Freshness::Fresh && !item.evidence.errorCode) {
                for (const auto &address : item.value.addresses) {
                    if (!address.address || address.address->native().isLoopback() ||
                        address.address->native().isNull())
                        continue;
                    auto raw = address.address->native();
                    raw.setScopeId({});
                    auto subnet = IpSubnet::parse(raw.toString() + "/" + QString::number(address.prefix));
                    if (!subnet)
                        continue;
                    LanScope scope{network.interfaceId, network.nativeInterfaceId, item.value.name,
                                   subnet.value()};
                    if (scope.validate() && !seen.contains(scope.key())) {
                        seen.insert(scope.key());
                        result.push_back(scope);
                    }
                }
            }
    return Result<QVector<LanScope>>::success(result);
}
Result<LanPermit> LanAccess::authorize(const LanScope &scope, const WorkspaceContext &context,
                                       const NetworkEnvironment &environment,
                                       const PlatformSnapshot &snapshot, bool confirmed) {
    auto valid = scope.validate();
    if (!valid)
        return Result<LanPermit>::failure(valid.error());
    if (!confirmed || context.workspaceId.isNull() || context.generation != environment.generation ||
        context.environmentSignature != environment.signature || !environment.fresh())
        return Result<LanPermit>::failure(
            denied("Confirm the LAN scope on the same fresh workspace connection."));
    auto available = scopes(snapshot, environment);
    if (!available)
        return Result<LanPermit>::failure(available.error());
    for (const auto &item : available.value())
        if (item.key() == scope.key() && item.nativeInterfaceId == scope.nativeInterfaceId)
            return Result<LanPermit>::success(LanPermit(scope, context));
    return Result<LanPermit>::failure(
        denied("The requested prefix is not assigned to the selected physical interface."));
}
Status LanRateLimiter::acquire(const QString &key, int intervalSeconds) {
    if (key.isEmpty() || key.size() > 2048 || intervalSeconds < 1 || intervalSeconds > 300)
        return Status::failure(denied("Invalid collection interval."));
    auto now = clock_.elapsed();
    auto old = previous_.constFind(key);
    if (old != previous_.cend() && now - *old < qint64(intervalSeconds) * 1000)
        return Status::failure({ErrorCode::Conflict,
                                "Wait for the collection interval before refreshing this scope again.", true,
                                "lan_rate_limit"});
    if (previous_.size() >= 2048) {
        for (auto it = previous_.begin(); it != previous_.end();)
            if (now - it.value() > 300000)
                it = previous_.erase(it);
            else
                ++it;
        if (previous_.size() >= 2048)
            return Status::failure(denied("The collection rate-limit registry is full."));
    }
    previous_.insert(key, now);
    return success();
}
} // namespace netraxis
