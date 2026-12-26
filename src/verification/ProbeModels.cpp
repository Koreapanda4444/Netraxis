#include "ProbeModels.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <cmath>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Invalid diagnostic target, measurement or provenance.", false,
            "verification"};
}
bool bounded(const QString &s, int n) { return s.size() <= n && !s.contains(QChar::Null); }
bool numeric(double v, double max = 86400000) { return std::isfinite(v) && v >= 0 && v <= max; }
} // namespace
QString probeKindName(ProbeKind k) {
    static const QStringList names{"Link",
                                   "Address",
                                   "Route",
                                   "Gateway",
                                   "DNS",
                                   "TCP",
                                   "UDP",
                                   "RTT / loss / jitter",
                                   "Local service",
                                   "LAN service",
                                   "External service"};
    return names.value(int(k), "Unknown");
}
QString probeOutcomeName(ProbeOutcome s) {
    static const QStringList names{
        "Passed", "Failed", "Inconclusive", "Unsupported", "Permission required", "Skipped", "Cancelled"};
    return names.value(int(s), "Unknown");
}
Status ProbeSpec::validate() const {
    static const QRegularExpression signature("^[0-9a-f]{64}$");
    if (id.isNull() || context.workspaceId.isNull() || !context.generation ||
        !signature.match(QString::fromLatin1(context.environmentSignature)).hasMatch() || int(kind) < 0 ||
        int(kind) > 10 || target.isEmpty() || !bounded(target, 253) || timeoutMs < 100 || timeoutMs > 5000 ||
        sampleCount < 1 || sampleCount > 8 || sampleIntervalMs < 100 || sampleIntervalMs > 2000 ||
        udpPayload.size() > 64)
        return Status::failure(invalid());
    if (kind != ProbeKind::Dns) {
        auto ip = IpAddress::parse(target);
        if (!ip || ip.value().native().isNull() || ip.value().native().isMulticast() ||
            ip.value().native() == QHostAddress(QHostAddress::Broadcast) || ip.value().isV4() == ipv6)
            return Status::failure(invalid());
    }
    if ((kind == ProbeKind::Tcp || kind == ProbeKind::Udp || kind == ProbeKind::ServiceLocal ||
         kind == ProbeKind::ServiceLan || kind == ProbeKind::ServiceExternal) &&
        !port)
        return Status::failure(invalid());
    for (const auto &s : {sourceAddress, resolverAddress})
        if (!s.isEmpty()) {
            auto ip = IpAddress::parse(s);
            if (!ip || ip.value().native().isNull() || ip.value().native().isMulticast() ||
                ip.value().native() == QHostAddress(QHostAddress::Broadcast))
                return Status::failure(invalid());
        }
    if (kind != ProbeKind::Dns && !sourceAddress.isEmpty() &&
        IpAddress::parse(sourceAddress).value().isV4() == ipv6)
        return Status::failure(invalid());
    return success();
}
QJsonObject ProbeSpec::publicJson() const {
    return {{"id", id.toString()},
            {"kind", int(kind)},
            {"target", target},
            {"source", sourceAddress},
            {"resolver", resolverAddress},
            {"port", port},
            {"interface", interfaceId.toString()},
            {"timeoutMs", timeoutMs},
            {"samples", sampleCount},
            {"intervalMs", sampleIntervalMs},
            {"ipv6", ipv6},
            {"payloadBytes", udpPayload.size()}};
}
ProbeResult probeResult(const ProbeSpec &s, ProbeKind kind, const QString &method) {
    ProbeResult r;
    r.requestId = s.id;
    r.kind = kind;
    r.target = s.target;
    r.source = s.sourceAddress;
    r.port = s.port;
    r.method = method;
    r.permission = "Standard process rights; native capability errors are reported explicitly";
    r.startedAt = QDateTime::currentDateTimeUtc();
    r.evidence.id = QUuid::createUuid();
    r.evidence.subjectId = s.context.workspaceId;
    r.evidence.kind = EvidenceKind::Observed;
    r.evidence.source = method;
    r.evidence.authority = "Local diagnostic observer";
    r.evidence.observedAt = r.startedAt;
    r.evidence.validForMs = 30000;
    r.evidence.capability = Availability::ReadOnly;
    return r;
}
void finishProbe(ProbeResult &r, ProbeOutcome outcome, const QString &detail,
                 const std::optional<Error> &error) {
    r.outcome = outcome;
    r.completedAt = QDateTime::currentDateTimeUtc();
    if (r.completedAt < r.startedAt) {
        r.metrics.insert("wallClockRollbackMs", double(r.completedAt.msecsTo(r.startedAt)));
        r.details << "Wall clock moved backwards; elapsed time uses an uncalibrated monotonic timer.";
        r.completedAt = r.startedAt;
    }
    r.evidence.observedAt = r.completedAt;
    if (!detail.isEmpty())
        r.details << detail;
    r.error = error;
    if (error)
        r.evidence.errorCode = error->code;
    if (outcome == ProbeOutcome::PermissionDenied)
        r.evidence.capability = Availability::RequiresElevation;
    else if (outcome == ProbeOutcome::Unsupported)
        r.evidence.capability = Availability::Unsupported;
}
Status ProbeResult::validate() const {
    if (id.isNull() || requestId.isNull() || int(kind) < 0 || int(kind) > 10 || int(outcome) < 0 ||
        int(outcome) > 6 || !bounded(target, 253) || !bounded(source, 253) || method.isEmpty() ||
        !bounded(method, 256) || !bounded(permission, 512) || !numeric(elapsedMs) ||
        (clockErrorMs != -1 && !numeric(clockErrorMs, 10000)) || !startedAt.isValid() ||
        !completedAt.isValid() || completedAt < startedAt || samples.size() > 16 || details.size() > 64 ||
        !evidence.validate() || QJsonDocument(metrics).toJson(QJsonDocument::Compact).size() > 16384)
        return Status::failure(invalid());
    for (const auto &s : samples)
        if (int(s.outcome) < 0 || int(s.outcome) > 6 || (s.valueMs && !numeric(*s.valueMs)) ||
            !bounded(s.detail, 2048))
            return Status::failure(invalid());
    for (const auto &d : details)
        if (!bounded(d, 2048))
            return Status::failure(invalid());
    if (error && (int(error->code) < 0 || int(error->code) > int(ErrorCode::Internal) ||
                  !bounded(error->message, 4096) || !bounded(error->component, 128)))
        return Status::failure(invalid());
    return success();
}
QJsonObject ProbeResult::toJson() const {
    QJsonArray a, d;
    for (const auto &s : samples) {
        QJsonObject o{{"outcome", int(s.outcome)}, {"detail", s.detail}};
        if (s.valueMs)
            o.insert("ms", *s.valueMs);
        a << o;
    }
    for (const auto &detail : details)
        d << detail;
    QJsonObject o{{"id", id.toString()},
                  {"request", requestId.toString()},
                  {"kind", int(kind)},
                  {"outcome", int(outcome)},
                  {"target", target},
                  {"source", source},
                  {"port", port},
                  {"method", method},
                  {"permission", permission},
                  {"elapsedMs", elapsedMs},
                  {"clockErrorMs", clockErrorMs},
                  {"started", startedAt.toUTC().toString(Qt::ISODateWithMs)},
                  {"completed", completedAt.toUTC().toString(Qt::ISODateWithMs)},
                  {"samples", a},
                  {"details", d},
                  {"evidence", evidence.toJson()},
                  {"metrics", metrics}};
    if (error)
        o.insert("error", QJsonObject{{"code", int(error->code)},
                                      {"message", error->message},
                                      {"component", error->component}});
    return o;
}
Result<ProbeResult> ProbeResult::fromJson(const QJsonObject &o) {
    ProbeResult r;
    r.id = QUuid(o.value("id").toString());
    r.requestId = QUuid(o.value("request").toString());
    r.kind = ProbeKind(o.value("kind").toInt(-1));
    r.outcome = ProbeOutcome(o.value("outcome").toInt(-1));
    r.target = o.value("target").toString();
    r.source = o.value("source").toString();
    r.port = quint16(o.value("port").toInt());
    r.method = o.value("method").toString();
    r.permission = o.value("permission").toString();
    r.elapsedMs = o.value("elapsedMs").toDouble(-1);
    r.clockErrorMs = o.value("clockErrorMs").toDouble(-1);
    r.startedAt = QDateTime::fromString(o.value("started").toString(), Qt::ISODateWithMs);
    r.completedAt = QDateTime::fromString(o.value("completed").toString(), Qt::ISODateWithMs);
    if (!o.value("samples").isArray() || o.value("samples").toArray().size() > 16 ||
        !o.value("details").isArray() || o.value("details").toArray().size() > 64 ||
        o.value("port").toInt(-1) < 0 || o.value("port").toInt(-1) > 65535)
        return Result<ProbeResult>::failure(invalid());
    for (const auto &j : o.value("samples").toArray()) {
        auto s = j.toObject();
        ProbeSample sample;
        sample.outcome = ProbeOutcome(s.value("outcome").toInt(-1));
        sample.detail = s.value("detail").toString();
        if (s.contains("ms"))
            sample.valueMs = s.value("ms").toDouble(-1);
        r.samples << sample;
    }
    for (const auto &d : o.value("details").toArray()) {
        if (!d.isString())
            return Result<ProbeResult>::failure(invalid());
        r.details << d.toString();
    }
    auto e = Evidence::fromJson(o.value("evidence").toObject());
    if (!e)
        return Result<ProbeResult>::failure(e.error());
    r.evidence = e.value();
    r.metrics = o.value("metrics").toObject();
    if (o.contains("error")) {
        auto e = o.value("error").toObject();
        r.error = Error{ErrorCode(e.value("code").toInt(-1)), e.value("message").toString(), false,
                        e.value("component").toString()};
    }
    auto v = r.validate();
    return v ? Result<ProbeResult>::success(r) : Result<ProbeResult>::failure(v.error());
}
Status DiagnosticRun::validate() const {
    if (id.isNull() || context.workspaceId.isNull() ||
        !QRegularExpression("^[0-9a-f]{64}$")
             .match(QString::fromLatin1(context.environmentSignature))
             .hasMatch() ||
        !context.generation || !startedAt.isValid() || !completedAt.isValid() || completedAt < startedAt ||
        results.isEmpty() || results.size() > 64 || assertionResults.size() > 64 ||
        QJsonDocument(assertionResults).toJson(QJsonDocument::Compact).size() > 131072 ||
        QJsonDocument(metadata).toJson(QJsonDocument::Compact).size() > 16384)
        return Status::failure(invalid());
    QSet<QUuid> ids;
    for (const auto &r : results)
        if (!r.validate() || r.evidence.subjectId != context.workspaceId || ids.contains(r.id) ||
            r.startedAt < startedAt || r.completedAt > completedAt)
            return Status::failure(invalid());
        else
            ids << r.id;
    if (QJsonDocument(toJson()).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024)
        return Status::failure(invalid());
    return success();
}
QJsonObject DiagnosticRun::toJson() const {
    QJsonArray resultsJson;
    for (const auto &r : results)
        resultsJson << r.toJson();
    return {{"type", "verification-v1"},
            {"id", id.toString()},
            {"workspace", context.workspaceId.toString()},
            {"environment", QString::fromLatin1(context.environmentSignature)},
            {"generation", QString::number(context.generation)},
            {"manual", context.manual},
            {"started", startedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"completed", completedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"results", resultsJson},
            {"assertions", assertionResults},
            {"metadata", metadata}};
}
Result<DiagnosticRun> DiagnosticRun::fromJson(const QJsonObject &o) {
    DiagnosticRun run;
    run.id = QUuid(o.value("id").toString());
    if (o.contains("assertions") && !o.value("assertions").isArray())
        return Result<DiagnosticRun>::failure(invalid());
    run.assertionResults = o.value("assertions").toArray();
    if (o.contains("metadata") && !o.value("metadata").isObject())
        return Result<DiagnosticRun>::failure(invalid());
    run.metadata = o.value("metadata").toObject();
    run.context.workspaceId = QUuid(o.value("workspace").toString());
    if (o.contains("manual") && !o.value("manual").isBool())
        return Result<DiagnosticRun>::failure(invalid());
    run.context.manual = o.value("manual").toBool();
    run.context.environmentSignature = o.value("environment").toString().toLatin1();
    bool ok = false;
    run.context.generation = o.value("generation").toString().toULongLong(&ok);
    run.startedAt = QDateTime::fromString(o.value("started").toString(), Qt::ISODateWithMs);
    run.completedAt = QDateTime::fromString(o.value("completed").toString(), Qt::ISODateWithMs);
    if (!ok || o.value("type") != "verification-v1" || !o.value("results").isArray() ||
        o.value("results").toArray().size() > 64 ||
        QJsonDocument(o).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024)
        return Result<DiagnosticRun>::failure(invalid());
    for (const auto &j : o.value("results").toArray()) {
        auto r = ProbeResult::fromJson(j.toObject());
        if (!r)
            return Result<DiagnosticRun>::failure(r.error());
        run.results << r.value();
    }
    auto v = run.validate();
    return v ? Result<DiagnosticRun>::success(run) : Result<DiagnosticRun>::failure(v.error());
}
} // namespace netraxis
