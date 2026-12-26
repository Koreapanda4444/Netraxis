#pragma once
#include "ExposureDependencies.h"
namespace netraxis {
struct ServicePublishIntent {
    QUuid id, serviceId, endpointId, interfaceId, firstRouterId;
    WorkspaceContext context;
    QString targetAddress;
    quint16 externalPort = 0;
    Transport transport = Transport::Tcp;
    ServicePathScope scope = ServicePathScope::Internet;
    QVector<IpSubnet> allowedPeers;
    Status validate() const;
    Status validateFor(const ListeningService &) const;
    QJsonObject toJson() const;
    static Result<ServicePublishIntent> fromJson(const QJsonObject &);
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::ServicePublishIntent)
