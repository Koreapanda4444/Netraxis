#pragma once
#include "GatewayDatagram.h"
#include "RouterHttpClient.h"
namespace netraxis {
enum class MappingProtocol { Upnp, Pcp, NatPmp };
QString mappingProtocolName(MappingProtocol);
struct MappingSpec {
    QUuid ownerId;
    Transport transport = Transport::Tcp;
    quint16 internalPort = 0, externalPort = 0;
    quint32 lifetimeSeconds = 3600;
    Status validate() const;
};
struct MappingEntry {
    MappingSpec spec;
    QString internalAddress, externalAddress, description, remoteHost;
    quint32 serverEpoch = 0;
    bool enabled = true, owned = false;
};
struct MappingLease {
    MappingEntry entry;
    MappingProtocol protocol;
    QByteArray networkSignature, profileRevision;
    quint64 networkGeneration = 0;
    std::shared_ptr<SecretValue> nonce;
    QDateTime observedAt, expiresAt, renewAt;
    QDeadlineTimer expiry, renewal;
    bool validFor(const GatewayObservation &) const;
};
struct MappingInventory {
    QVector<MappingEntry> entries;
    bool complete = false;
    QString limitation;
};
struct UpnpService {
    QString type;
    QUrl descriptionUrl, controlUrl, schemaUrl;
    QSet<QString> actions;
};
class IPortMappingProvider {
  public:
    virtual ~IPortMappingProvider() = default;
    virtual MappingProtocol protocol() const = 0;
    virtual Result<MappingInventory> inventory(const GatewayObservation &, const TaskContext &) = 0;
    virtual Result<MappingLease> create(const GatewayObservation &, const MappingSpec &,
                                        const TaskContext &) = 0;
    virtual Result<MappingLease> renew(const GatewayObservation &, const MappingLease &,
                                       const TaskContext &) = 0;
    virtual Status remove(const GatewayObservation &, const MappingLease &, const TaskContext &) = 0;
};
MappingLease makeMappingLease(const GatewayObservation &, MappingProtocol, MappingEntry,
                              std::shared_ptr<SecretValue> nonce = {});
} // namespace netraxis
