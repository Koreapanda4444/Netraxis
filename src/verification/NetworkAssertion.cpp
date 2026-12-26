#include "NetworkAssertion.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlQuery>
#include <cmath>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput,
            "Assertion needs a bounded target, explicit criterion, threshold and user-defined provenance.",
            false, "assertion"};
}
QString uid(const QUuid &id) { return id.toString(QUuid::WithoutBraces); }
} // namespace
QString assertionKindName(AssertionKind k) {
    static const QStringList names{"TCP handshake",
                                   "UDP reply",
                                   "DNS address result",
                                   "Gateway echo",
                                   "Native route present",
                                   "Maximum mean RTT (ms)",
                                   "Maximum ICMP non-response (%)",
                                   "Maximum RTT jitter (ms)"};
    return names.value(int(k), "Unknown");
}
QString assertionStateName(AssertionState s) {
    static const QStringList names{"Passed", "Failed", "Indeterminate", "Unsupported", "Disabled"};
    return names.value(int(s), "Unknown");
}
ProbeSpec assertionProbe(const NetworkAssertion &a, const WorkspaceContext &context) {
    ProbeSpec s;
    s.context = context;
    s.target = a.target;
    s.port = a.port;
    s.ipv6 = a.ipv6;
    s.resolverAddress = a.resolverAddress;
    s.sampleCount = qMax(4, a.minimumSamples);
    s.kind = a.kind == AssertionKind::TcpConnect     ? ProbeKind::Tcp
             : a.kind == AssertionKind::UdpReply     ? ProbeKind::Udp
             : a.kind == AssertionKind::DnsResolve   ? ProbeKind::Dns
             : a.kind == AssertionKind::GatewayEcho  ? ProbeKind::Gateway
             : a.kind == AssertionKind::RoutePresent ? ProbeKind::Route
                                                     : ProbeKind::Rtt;
    return s;
}
Status NetworkAssertion::validate() const {
    if (id.isNull() || workspaceId.isNull() || name.trimmed().isEmpty() || name.size() > 256 ||
        name.contains(QChar::Null) || int(kind) < 0 || int(kind) > 7 || !std::isfinite(limit) || limit < 0 ||
        limit > (kind == AssertionKind::MaximumLoss ? 100 : 60000) || minimumSamples < 1 ||
        minimumSamples > 8 || maximumAgeSeconds < 1 || maximumAgeSeconds > 3600 || !definition.validate() ||
        definition.subjectId != id || definition.kind != EvidenceKind::UserDefined)
        return Status::failure(invalid());
    auto s = assertionProbe(*this, {workspaceId, QByteArray(64, 'a'), 1, false});
    auto valid = s.validate();
    if (!valid)
        return valid;
    if (kind == AssertionKind::DnsResolve && (!buildDnsQuestion(target, ipv6, 0) || IpAddress::parse(target)))
        return Status::failure(invalid());
    return success();
}
QJsonObject NetworkAssertion::toJson() const {
    return {{"id", id.toString()},
            {"workspace", workspaceId.toString()},
            {"name", name},
            {"target", target},
            {"resolver", resolverAddress},
            {"kind", int(kind)},
            {"port", port},
            {"ipv6", ipv6},
            {"enabled", enabled},
            {"limit", limit},
            {"minimumSamples", minimumSamples},
            {"maximumAgeSeconds", maximumAgeSeconds},
            {"definition", definition.toJson()}};
}
Result<NetworkAssertion> NetworkAssertion::fromJson(const QJsonObject &o) {
    NetworkAssertion a;
    a.id = QUuid(o.value("id").toString());
    a.workspaceId = QUuid(o.value("workspace").toString());
    a.name = o.value("name").toString();
    a.target = o.value("target").toString();
    a.resolverAddress = o.value("resolver").toString();
    a.kind = AssertionKind(o.value("kind").toInt(-1));
    int port = o.value("port").toInt(-1);
    if (port < 0 || port > 65535 || !o.value("enabled").isBool() || !o.value("ipv6").isBool())
        return Result<NetworkAssertion>::failure(invalid());
    a.port = quint16(port);
    a.ipv6 = o.value("ipv6").toBool();
    a.enabled = o.value("enabled").toBool();
    a.limit = o.value("limit").toDouble(-1);
    a.minimumSamples = o.value("minimumSamples").toInt(-1);
    a.maximumAgeSeconds = o.value("maximumAgeSeconds").toInt(-1);
    auto proof = Evidence::fromJson(o.value("definition").toObject());
    if (!proof)
        return Result<NetworkAssertion>::failure(proof.error());
    a.definition = proof.value();
    auto v = a.validate();
    return v ? Result<NetworkAssertion>::success(a) : Result<NetworkAssertion>::failure(v.error());
}
QJsonObject AssertionEvaluation::toJson(const NetworkAssertion &a) const {
    QJsonArray p;
    for (const auto &id : probes)
        p << id.toString();
    return {{"assertion", a.toJson()},
            {"state", int(state)},
            {"explanation", explanation},
            {"probes", p},
            {"evaluatedAt", evaluatedAt.toUTC().toString(Qt::ISODateWithMs)}};
}
AssertionEvaluation evaluateAssertion(const NetworkAssertion &a, const DiagnosticRun &run,
                                      const QDateTime &now) {
    AssertionEvaluation e;
    e.assertionId = a.id;
    e.evaluatedAt = now;
    auto finish = [&](AssertionState s, const QString &text) {
        e.state = s;
        e.explanation = text;
        return e;
    };
    if (!a.validate() || !run.validate() || a.workspaceId != run.context.workspaceId)
        return finish(AssertionState::Indeterminate,
                      "Assertion or measurement is invalid or belongs to another workspace.");
    if ((run.metadata.value("recognizedNetworkChanged") == true ||
         run.metadata.value("contextRevoked") == true))
        return finish(AssertionState::Indeterminate,
                      "Recognized network changed; this snapshot cannot satisfy a workspace assertion.");
    if (!a.enabled)
        return finish(AssertionState::Disabled, "This user-defined assertion is disabled.");
    auto age = run.completedAt.msecsTo(now);
    if (age < 0 || age > qint64(a.maximumAgeSeconds) * 1000)
        return finish(AssertionState::Indeterminate,
                      "Measurement is stale or clock-skewed for this assertion.");
    auto spec = assertionProbe(a, run.context);
    const ProbeResult *selected = nullptr;
    for (const auto &r : run.results) {
        bool target =
            r.target.compare(a.target, a.kind == AssertionKind::DnsResolve ? Qt::CaseInsensitive
                                                                           : Qt::CaseSensitive) == 0;
        if (a.kind == AssertionKind::GatewayEcho)
            target |= r.metrics.value("routeDestination").toString() == a.target;
        if (r.kind != spec.kind || !target)
            continue;
        if ((a.kind == AssertionKind::TcpConnect || a.kind == AssertionKind::UdpReply) && r.port != a.port)
            continue;
        selected = &r;
    }
    if (!selected)
        return finish(AssertionState::Indeterminate,
                      "No matching target, port and probe method in this run.");
    const auto &r = *selected;
    e.probes = {r.id};
    if (r.evidence.kind != EvidenceKind::Observed && r.evidence.kind != EvidenceKind::DeviceReported)
        return finish(AssertionState::Indeterminate,
                      "Expected or inferred data cannot satisfy a measured assertion.");
    if (r.outcome == ProbeOutcome::Unsupported)
        return finish(AssertionState::Unsupported, "The platform does not support the required probe.");
    if (r.outcome == ProbeOutcome::PermissionDenied || r.outcome == ProbeOutcome::Skipped ||
        r.outcome == ProbeOutcome::Cancelled)
        return finish(AssertionState::Indeterminate,
                      "Permission, prerequisites or cancellation prevented the required measurement.");
    if (a.kind == AssertionKind::DnsResolve) {
        auto family = r.metrics.value("recordFamily").toString(r.metrics.value("outputFamily").toString());
        if (family != (a.ipv6 ? "AAAA" : "A"))
            return finish(AssertionState::Indeterminate, "DNS output family differs from the assertion.");
    }
    if (a.kind <= AssertionKind::RoutePresent) {
        if (r.outcome == ProbeOutcome::Passed)
            return finish(AssertionState::Passed,
                          "The recorded probe satisfies this explicitly defined criterion; broader network "
                          "or application health is separate.");
        if (r.outcome == ProbeOutcome::Failed)
            return finish(AssertionState::Failed,
                          "The matching probe recorded a negative result for this criterion.");
        return finish(AssertionState::Indeterminate,
                      "No definitive result; silence or ambiguity cannot establish a failed endpoint.");
    }
    auto key = a.kind == AssertionKind::MaximumMeanRtt ? "meanMs"
               : a.kind == AssertionKind::MaximumLoss  ? "lossPercent"
                                                       : "jitterMs";
    int count = r.metrics.value(a.kind == AssertionKind::MaximumLoss ? "attempted" : "responses").toInt(-1);
    auto metric = r.metrics.value(key);
    if (r.error || count < a.minimumSamples || (a.kind == AssertionKind::MaximumJitter && count < 2) ||
        !metric.isDouble() || !std::isfinite(metric.toDouble()) || metric.toDouble() < 0)
        return finish(
            AssertionState::Indeterminate,
            "Insufficient valid samples or required statistic; capability errors are not packet loss.");
    return finish(metric.toDouble() <= a.limit ? AssertionState::Passed : AssertionState::Failed,
                  QString(key) + " = " + QString::number(metric.toDouble(), 'g', 6) + "; maximum " +
                      QString::number(a.limit) +
                      ". This criterion applies only to the documented ICMP sampling method.");
}
Status AssertionStore::save(const NetworkAssertion &a) {
    auto v = store_.checkThread();
    if (!v)
        return v;
    v = a.validate();
    if (!v)
        return v;
    return store_.transaction([&]() -> Status {
        QSqlQuery q(store_.database());
        q.prepare("SELECT workspace_id FROM network_assertions WHERE id=?");
        q.addBindValue(uid(a.id));
        if (!q.exec())
            return Status::failure(storageError("Read assertion owner"));
        if (q.next()) {
            if (QUuid(q.value(0).toString()) != a.workspaceId)
                return Status::failure(invalid());
        } else {
            q.prepare("SELECT COUNT(*) FROM network_assertions WHERE workspace_id=?");
            q.addBindValue(uid(a.workspaceId));
            if (!q.exec() || !q.next())
                return Status::failure(storageError("Count workspace assertions"));
            if (q.value(0).toInt() >= 64)
                return Status::failure(invalid());
        }
        q.prepare("INSERT INTO network_assertions(id,workspace_id,updated_at,payload) VALUES(?,?,?,?) ON "
                  "CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at,payload=excluded.payload WHERE "
                  "workspace_id=excluded.workspace_id");
        q.addBindValue(uid(a.id));
        q.addBindValue(uid(a.workspaceId));
        q.addBindValue(QDateTime::currentMSecsSinceEpoch());
        q.addBindValue(QString::fromUtf8(QJsonDocument(a.toJson()).toJson(QJsonDocument::Compact)));
        return q.exec() ? success() : Status::failure(storageError("Save user assertion"));
    });
}
Result<QVector<NetworkAssertion>> AssertionStore::list(const QUuid &workspace) {
    auto v = store_.checkThread();
    if (!v)
        return Result<QVector<NetworkAssertion>>::failure(v.error());
    if (workspace.isNull())
        return Result<QVector<NetworkAssertion>>::failure(invalid());
    QSqlQuery q(store_.database());
    q.prepare(
        "SELECT id,payload FROM network_assertions WHERE workspace_id=? ORDER BY updated_at DESC LIMIT 65");
    q.addBindValue(uid(workspace));
    if (!q.exec())
        return Result<QVector<NetworkAssertion>>::failure(storageError("List user assertions"));
    QVector<NetworkAssertion> out;
    while (q.next()) {
        auto bytes = q.value(1).toByteArray();
        if (out.size() >= 64 || bytes.size() > 16384)
            return Result<QVector<NetworkAssertion>>::failure(invalid());
        auto a = NetworkAssertion::fromJson(QJsonDocument::fromJson(bytes).object());
        if (!a || a.value().workspaceId != workspace || a.value().id != QUuid(q.value(0).toString()))
            return Result<QVector<NetworkAssertion>>::failure(invalid());
        out << a.value();
    }
    return Result<QVector<NetworkAssertion>>::success(out);
}
Status AssertionStore::remove(const QUuid &workspace, const QUuid &id) {
    auto v = store_.checkThread();
    if (!v)
        return v;
    if (workspace.isNull() || id.isNull())
        return Status::failure(invalid());
    QSqlQuery q(store_.database());
    q.prepare("DELETE FROM network_assertions WHERE id=? AND workspace_id=?");
    q.addBindValue(uid(id));
    q.addBindValue(uid(workspace));
    return q.exec() ? success() : Status::failure(storageError("Delete assertion"));
}
} // namespace netraxis
