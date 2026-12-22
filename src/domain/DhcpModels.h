#pragma once
#include "LanModels.h"
namespace netraxis {
struct ReportedDhcpLease {
    QUuid routerId, workspaceId;
    QByteArray hardwareAddress;
    std::optional<IpAddress> address;
    QString hostname;
    QDateTime acquiredAt, expiresAt;
    Evidence evidence;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<ReportedDhcpLease> fromJson(const QJsonObject &object);
};
struct DhcpReservation {
    QUuid id, routerId, workspaceId;
    QByteArray hardwareAddress;
    std::optional<IpAddress> address;
    QString hostname;
    bool enabled = true;
    Evidence evidence;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<DhcpReservation> fromJson(const QJsonObject &object);
};
Status validateReservations(const QVector<DhcpReservation> &reservations, const QUuid &router,
                            const QUuid &workspace);
} // namespace netraxis
