#pragma once
#include "NetworkPlatform.h"
namespace netraxis {
inline QUuid nativeIdentity(const PlatformDescriptor &platform, const QString &key) {
    return QUuid::createUuidV5(QUuid("69ddc6df-fb83-4dc6-a1a8-ecb382791214"),
                               (platform.hostIdentity + "/" + key).toUtf8());
}
template <class T>
Observation<T> nativeObservation(T value, const PlatformDescriptor &platform, const QString &subject,
                                 const QString &source, std::optional<ErrorCode> error = {}) {
    return {std::move(value),
            {QUuid::createUuid(),
             nativeIdentity(platform, subject),
             EvidenceKind::Observed,
             source,
             platform.name,
             QDateTime::currentDateTimeUtc(),
             {},
             10000,
             Availability::ReadOnly,
             error}};
}
} // namespace netraxis
