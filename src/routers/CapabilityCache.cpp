#include "CapabilityCache.h"
#include "domain/RouterAccessPolicy.h"
#include <QCryptographicHash>
#include <QJsonDocument>
namespace netraxis {
QString CapabilityCacheKey::text() const {
    return routerId.toString(QUuid::WithoutBraces) + "/" + adapterId + "/" +
           QString::fromLatin1(profileRevision) + "/" + QString::fromLatin1(environmentSignature) + "/" +
           QString::number(sessionEpoch) + "/" + firmware;
}
Status CapabilityCacheKey::validate() const {
    if (routerId.isNull() || adapterId.isEmpty() || adapterId.size() > 64 || firmware.size() > 256 ||
        profileRevision.size() != 64 || QByteArray::fromHex(profileRevision).toHex() != profileRevision ||
        environmentSignature.size() != 64 ||
        QByteArray::fromHex(environmentSignature).toHex() != environmentSignature)
        return Status::failure(
            {ErrorCode::InvalidInput, "The capability cache key is invalid.", false, "router_cache"});
    return success();
}
CapabilityCacheKey capabilityCacheKey(const RouterCall &call) {
    QJsonObject profile{{"router", call.profile.id.toString(QUuid::WithoutBraces)},
                        {"workspace", call.linkedWorkspace.toString(QUuid::WithoutBraces)},
                        {"adapter", call.profile.adapterId},
                        {"principal", call.principal},
                        {"endpoint", call.profile.endpoint.toString(QUrl::FullyEncoded)},
                        {"credential_ref", call.profile.credentialRef},
                        {"plaintext", call.profile.plaintextAcknowledged}};
    profile.insert("trust_policy", call.access ? call.access->toJson() : RouterAccessPolicy{}.toJson());
    auto revision = QCryptographicHash::hash(QJsonDocument(profile).toJson(QJsonDocument::Compact),
                                             QCryptographicHash::Sha256)
                        .toHex();
    return {call.profile.id,
            call.profile.adapterId,
            call.firmware,
            revision,
            call.workspace.environmentSignature,
            call.sessionEpoch};
}
Status CapabilityCache::put(const CapabilityCacheKey &key, const RouterProbeReport &report, int ttlMs) {
    auto valid = key.validate();
    if (!valid)
        return valid;
    valid = report.validate(key.routerId);
    if (!valid)
        return valid;
    const auto age = report.checkedAt.msecsTo(QDateTime::currentDateTimeUtc());
    if (ttlMs < 1000 || ttlMs > 300000 || age < 0 || age >= ttlMs ||
        (!report.identity.firmware.isEmpty() && report.identity.firmware != key.firmware))
        return Status::failure({ErrorCode::Conflict,
                                "The report expired or its firmware does not match this cache entry.", false,
                                "router_cache"});
    qint64 effectiveTtl = ttlMs - age;
    for (const auto &capability : report.capabilities)
        if (capability.evidence) {
            const auto &e = *capability.evidence;
            if (!e.validForMs || e.freshness() != Freshness::Fresh)
                return Status::failure({ErrorCode::Conflict,
                                        "The capability evidence is not fresh enough to cache.", false,
                                        "router_cache"});
            effectiveTtl =
                qMin(effectiveTtl, *e.validForMs - e.observedAt.msecsTo(QDateTime::currentDateTimeUtc()));
        }
    if (report.identity.evidence) {
        const auto &e = *report.identity.evidence;
        if (!e.validForMs || e.freshness() != Freshness::Fresh)
            return Status::failure({ErrorCode::Conflict,
                                    "The identity evidence is not fresh enough to cache.", false,
                                    "router_cache"});
        effectiveTtl =
            qMin(effectiveTtl, *e.validForMs - e.observedAt.msecsTo(QDateTime::currentDateTimeUtc()));
    }
    if (effectiveTtl <= 0)
        return Status::failure(
            {ErrorCode::Conflict, "The report expired before it could be cached.", false, "router_cache"});
    invalidateRouter(key.routerId);
    if (entries_.size() >= 128) {
        auto oldest = entries_.begin();
        for (auto it = entries_.begin(); it != entries_.end(); ++it)
            if (it->expires.remainingTime() < oldest->expires.remainingTime())
                oldest = it;
        entries_.erase(oldest);
    }
    entries_.insert(key.text(), Entry{key, report, QDeadlineTimer(effectiveTtl)});
    return success();
}
std::optional<RouterProbeReport> CapabilityCache::get(const CapabilityCacheKey &key) {
    if (!key.validate())
        return {};
    auto found = entries_.find(key.text());
    if (found == entries_.end())
        return {};
    bool fresh = !found->expires.hasExpired() && found->report.checkedAt <= QDateTime::currentDateTimeUtc();
    for (const auto &capability : found->report.capabilities)
        if (capability.evidence)
            fresh &= capability.evidence->freshness() == Freshness::Fresh;
    if (found->report.identity.evidence)
        fresh &= found->report.identity.evidence->freshness() == Freshness::Fresh;
    if (!fresh) {
        entries_.erase(found);
        return {};
    }
    return found->report;
}
void CapabilityCache::invalidateRouter(const QUuid &router) {
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->key.routerId == router)
            it = entries_.erase(it);
        else
            ++it;
    }
}
void CapabilityCache::invalidateEnvironment(const QByteArray &signature) {
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->key.environmentSignature != signature)
            it = entries_.erase(it);
        else
            ++it;
    }
}
} // namespace netraxis
