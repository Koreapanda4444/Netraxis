#pragma once
#include "domain/Evidence.h"
#include "workspaces/WorkspaceSession.h"
#include <QJsonArray>
namespace netraxis {
enum class TopologyNodeKind { Host, Interface, Gateway, Router, Device, AccessPoint, Vpn, Service, Internet };
enum class TopologyEdgeKind {
    AttachedInterface,
    DefaultGateway,
    ConfiguredEndpoint,
    Neighbor,
    Uplink,
    Translation,
    RoutedIpv6,
    ServiceBinding
};
enum class TopologyBasis { Confirmed, Inferred, Configured };
struct TopologyAddress {
    QString address;
    int prefix = -1;
    QString role;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<TopologyAddress> fromJson(const QJsonObject &);
};
struct TopologyNode {
    QUuid id, subjectId;
    TopologyNodeKind kind = TopologyNodeKind::Host;
    QString label, platform, stableIdentity;
    QVector<TopologyAddress> addresses;
    QVector<Evidence> evidence;
    Status validate() const;
    bool fresh() const;
    QJsonObject toJson() const;
    static Result<TopologyNode> fromJson(const QJsonObject &);
};
struct TopologyEdge {
    QUuid id, from, to;
    TopologyEdgeKind kind = TopologyEdgeKind::AttachedInterface;
    TopologyBasis basis = TopologyBasis::Inferred;
    QString reason;
    QVector<Evidence> evidence;
    Status validate() const;
    bool confirmed() const;
    QJsonObject toJson() const;
    static Result<TopologyEdge> fromJson(const QJsonObject &);
};
struct TopologyGraph {
    QUuid id, workspaceId;
    QByteArray environmentSignature;
    quint64 networkGeneration = 0;
    QDateTime capturedAt;
    QVector<TopologyNode> nodes;
    QVector<TopologyEdge> edges;
    QStringList limitations;
    Status validate() const;
    const TopologyNode *node(const QUuid &) const;
    QJsonObject toJson() const;
    static Result<TopologyGraph> fromJson(const QJsonObject &);
};
QUuid topologyId(const QUuid &workspace, const QString &key);
QString topologyNodeName(TopologyNodeKind);
QString topologyBasisName(TopologyBasis);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::TopologyGraph)
