#pragma once
#include "HostModels.h"
#include "core/Availability.h"
#include <QJsonObject>
namespace netraxis {
enum class EvidenceKind { Observed, DeviceReported, Inferred, UserDefined };
enum class Freshness { Fresh, Stale, ClockSkew, Unknown };
struct Evidence {
    QUuid id, subjectId;
    EvidenceKind kind = EvidenceKind::Observed;
    QString source, authority;
    QDateTime observedAt;
    std::optional<double> confidence;
    std::optional<qint64> validForMs;
    Availability capability = Availability::Unknown;
    std::optional<ErrorCode> errorCode;
    Status validate() const;
    Freshness freshness(const QDateTime &now = QDateTime::currentDateTimeUtc()) const;
    QJsonObject toJson() const;
    static Result<Evidence> fromJson(const QJsonObject &json);
};
template <class T> struct Observation {
    T value;
    Evidence evidence;
};
} // namespace netraxis
