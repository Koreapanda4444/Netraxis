#pragma once
#include "changes/ChangePreflight.h"
#include <QJsonArray>
namespace netraxis {
enum class ProbeKind {
    Link,
    Address,
    Route,
    Gateway,
    Dns,
    Tcp,
    Udp,
    Rtt,
    ServiceLocal,
    ServiceLan,
    ServiceExternal
};
enum class ProbeOutcome { Passed, Failed, Inconclusive, Unsupported, PermissionDenied, Skipped, Cancelled };
struct ProbeSpec {
    QUuid id = QUuid::createUuid(), interfaceId;
    WorkspaceContext context;
    ProbeKind kind = ProbeKind::Tcp;
    QString target, sourceAddress, resolverAddress;
    quint16 port = 0;
    int timeoutMs = 1000, sampleCount = 4, sampleIntervalMs = 200;
    bool ipv6 = false;
    QByteArray udpPayload;
    Status validate() const;
    QJsonObject publicJson() const;
};
struct ProbeSample {
    ProbeOutcome outcome = ProbeOutcome::Inconclusive;
    std::optional<double> valueMs;
    QString detail;
};
struct ProbeResult {
    QUuid id = QUuid::createUuid(), requestId;
    ProbeKind kind = ProbeKind::Tcp;
    ProbeOutcome outcome = ProbeOutcome::Inconclusive;
    QString target, source, method, permission;
    quint16 port = 0;
    double elapsedMs = 0, clockErrorMs = -1;
    QDateTime startedAt, completedAt;
    QVector<ProbeSample> samples;
    Evidence evidence;
    QJsonObject metrics;
    QStringList details;
    std::optional<Error> error;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<ProbeResult> fromJson(const QJsonObject &);
};
struct DiagnosticRun {
    QUuid id = QUuid::createUuid();
    WorkspaceContext context;
    QDateTime startedAt, completedAt;
    QVector<ProbeResult> results;
    QJsonArray assertionResults;
    QJsonObject metadata;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<DiagnosticRun> fromJson(const QJsonObject &);
};
ProbeResult probeResult(const ProbeSpec &, ProbeKind, const QString &method);
void finishProbe(ProbeResult &, ProbeOutcome, const QString &detail = {},
                 const std::optional<Error> &error = {});
QString probeKindName(ProbeKind);
QString probeOutcomeName(ProbeOutcome);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::DiagnosticRun)
Q_DECLARE_METATYPE(netraxis::ProbeResult)
