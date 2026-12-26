#pragma once
#include "DnsProbe.h"
#include "storage/SqliteStore.h"
namespace netraxis {
enum class AssertionKind {
    TcpConnect,
    UdpReply,
    DnsResolve,
    GatewayEcho,
    RoutePresent,
    MaximumMeanRtt,
    MaximumLoss,
    MaximumJitter
};
enum class AssertionState { Passed, Failed, Indeterminate, Unsupported, Disabled };
struct NetworkAssertion {
    QUuid id = QUuid::createUuid(), workspaceId;
    QString name, target, resolverAddress;
    AssertionKind kind = AssertionKind::TcpConnect;
    quint16 port = 0;
    bool ipv6 = false, enabled = true;
    double limit = 50;
    int minimumSamples = 3, maximumAgeSeconds = 60;
    Evidence definition;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<NetworkAssertion> fromJson(const QJsonObject &);
};
struct AssertionEvaluation {
    QUuid assertionId;
    AssertionState state = AssertionState::Indeterminate;
    QString explanation;
    QVector<QUuid> probes;
    QDateTime evaluatedAt;
    QJsonObject toJson(const NetworkAssertion &) const;
};
ProbeSpec assertionProbe(const NetworkAssertion &, const WorkspaceContext &);
AssertionEvaluation evaluateAssertion(const NetworkAssertion &, const DiagnosticRun &,
                                      const QDateTime &now = QDateTime::currentDateTimeUtc());
QString assertionKindName(AssertionKind);
QString assertionStateName(AssertionState);
class AssertionStore final {
  public:
    explicit AssertionStore(SqliteStore &s) : store_(s) {}
    Status save(const NetworkAssertion &);
    Status remove(const QUuid &workspace, const QUuid &id);
    Result<QVector<NetworkAssertion>> list(const QUuid &workspace);

  private:
    SqliteStore &store_;
};
} // namespace netraxis
