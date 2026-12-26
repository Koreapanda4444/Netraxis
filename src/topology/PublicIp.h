#pragma once
#include "NatTopology.h"
#include "core/TaskManager.h"
namespace netraxis {
struct PublicIpObservation {
    WorkspaceContext context;
    QString address;
    QUrl endpoint;
    Evidence evidence;
    // QNetworkAccessManager follows the OS route. This is never selected-interface proof.
    bool selectedPathVerified = false;
    Status validate() const;
};
Status validatePublicIpEndpoint(const QUrl &);
Result<PublicIpObservation> parsePublicIpReply(const WorkspaceContext &, const QUrl &, const QByteArray &);
Result<PublicIpObservation> observePublicIp(const WorkspaceContext &, const QUrl &, const TaskContext &);
QString comparePublicIp(const PublicIpObservation &, const RouterTopologyFacts &);
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::PublicIpObservation)
