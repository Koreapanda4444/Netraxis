#pragma once
#include "PortMapping.h"
namespace netraxis {
QByteArray pcpAnnounce(const IpAddress &source);
Result<QByteArray> encodePcpMap(const IpAddress &, const MappingSpec &, const SecretValue &nonce,
                                bool remove);
Result<MappingEntry> decodePcpMap(const QByteArray &, const MappingSpec &, const SecretValue &, bool remove);
QByteArray encodeNatPmp(const MappingSpec &, bool remove);
Result<MappingEntry> decodeNatPmp(const QByteArray &, const MappingSpec &, bool remove);
class UdpMappingProvider final : public IPortMappingProvider {
  public:
    UdpMappingProvider(MappingProtocol protocol, std::shared_ptr<IGatewayDatagrams> transport = {});
    MappingProtocol protocol() const override { return protocol_; }
    Result<MappingInventory> inventory(const GatewayObservation &, const TaskContext &) override;
    Result<MappingLease> create(const GatewayObservation &, const MappingSpec &,
                                const TaskContext &) override;
    Result<MappingLease> renew(const GatewayObservation &, const MappingLease &,
                               const TaskContext &) override;
    Status remove(const GatewayObservation &, const MappingLease &, const TaskContext &) override;

  private:
    Result<MappingLease> request(const GatewayObservation &, const MappingSpec &,
                                 std::shared_ptr<SecretValue>, bool, const TaskContext &);
    Status checkEpoch(const GatewayObservation &, const MappingLease &, const TaskContext &);
    MappingProtocol protocol_;
    std::shared_ptr<IGatewayDatagrams> transport_;
};
} // namespace netraxis
