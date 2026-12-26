#pragma once
#include "domain/Evidence.h"
namespace netraxis {
enum class ListenerBinding { Loopback, SpecificAddress, Wildcard };
struct ServiceEndpoint {
    QUuid id, hostId;
    quint64 processId = 0;
    QString executable, address;
    quint16 port = 0;
    Transport transport = Transport::Tcp;
    ListenerBinding binding = ListenerBinding::SpecificAddress;
    bool processVisible = false;
    std::optional<bool> ipv6Only;
    Evidence evidence;
    Status validate() const;
    bool fresh() const { return evidence.freshness() == Freshness::Fresh; }
    QJsonObject toJson() const;
    static Result<ServiceEndpoint> fromJson(const QJsonObject &);
};
struct ListeningService {
    QUuid id, hostId;
    QString name;
    QVector<ServiceEndpoint> listeners;
    QStringList limitations;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<ListeningService> fromJson(const QJsonObject &);
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::ListeningService)
