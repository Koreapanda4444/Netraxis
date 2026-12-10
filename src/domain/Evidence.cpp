#include "Evidence.h"
#include <cmath>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Invalid observation evidence.", false, "evidence"};
}
} // namespace
Status Evidence::validate() const {
    if (id.isNull() || subjectId.isNull() || source.trimmed().isEmpty() || source.size() > 256 ||
        authority.size() > 256 || !observedAt.isValid() || int(kind) < 0 || int(kind) > 3 ||
        int(capability) < 0 || int(capability) > int(Availability::Unknown) ||
        (confidence && (!std::isfinite(*confidence) || *confidence < 0 || *confidence > 1)) ||
        (validForMs && (*validForMs < 0 || *validForMs > 3650LL * 86400000)) ||
        (errorCode && (int(*errorCode) < 0 || int(*errorCode) > int(ErrorCode::Internal))))
        return Status::failure(invalid());
    return success();
}
Freshness Evidence::freshness(const QDateTime &now) const {
    if (!now.isValid() || !observedAt.isValid())
        return Freshness::Unknown;
    if (now < observedAt)
        return Freshness::ClockSkew;
    if (!validForMs)
        return Freshness::Unknown;
    return observedAt.msecsTo(now) >= *validForMs ? Freshness::Stale : Freshness::Fresh;
}
QJsonObject Evidence::toJson() const {
    QJsonObject o{{"version", 1},
                  {"id", id.toString(QUuid::WithoutBraces)},
                  {"subject", subjectId.toString(QUuid::WithoutBraces)},
                  {"kind", int(kind)},
                  {"source", source},
                  {"authority", authority},
                  {"observed_at", observedAt.toUTC().toString(Qt::ISODateWithMs)},
                  {"capability", int(capability)}};
    if (confidence)
        o.insert("confidence", *confidence);
    if (validForMs)
        o.insert("valid_for_ms", double(*validForMs));
    if (errorCode)
        o.insert("error_code", int(*errorCode));
    return o;
}
Result<Evidence> Evidence::fromJson(const QJsonObject &o) {
    for (auto key : {"id", "subject", "source", "authority", "observed_at"})
        if (!o.value(key).isString())
            return Result<Evidence>::failure(invalid());
    for (auto key : {"version", "kind", "capability"}) {
        auto v = o.value(key);
        if (!v.isDouble() || v.toDouble() != v.toInt(-1))
            return Result<Evidence>::failure(invalid());
    }
    if (o.value("version").toInt() != 1 || !o.value("observed_at").toString().endsWith('Z'))
        return Result<Evidence>::failure(invalid());
    Evidence value{QUuid(o.value("id").toString()),
                   QUuid(o.value("subject").toString()),
                   static_cast<EvidenceKind>(o.value("kind").toInt()),
                   o.value("source").toString(),
                   o.value("authority").toString(),
                   QDateTime::fromString(o.value("observed_at").toString(), Qt::ISODateWithMs),
                   {},
                   {},
                   static_cast<Availability>(o.value("capability").toInt()),
                   {}};
    if (o.contains("confidence")) {
        if (!o.value("confidence").isDouble())
            return Result<Evidence>::failure(invalid());
        value.confidence = o.value("confidence").toDouble();
    }
    if (o.contains("valid_for_ms")) {
        const auto n = o.value("valid_for_ms").toDouble(-1);
        if (!std::isfinite(n) || n < 0 || n > 3650LL * 86400000 || std::floor(n) != n)
            return Result<Evidence>::failure(invalid());
        value.validForMs = qint64(n);
    }
    if (o.contains("error_code")) {
        auto v = o.value("error_code");
        if (!v.isDouble() || v.toDouble() != v.toInt(-1))
            return Result<Evidence>::failure(invalid());
        value.errorCode = static_cast<ErrorCode>(v.toInt());
    }
    auto valid = value.validate();
    return valid ? Result<Evidence>::success(value) : Result<Evidence>::failure(valid.error());
}
} // namespace netraxis
