#pragma once
#include "PortMapping.h"
namespace netraxis {
Result<QVector<QUrl>> parseSsdpLocations(const GatewayObservation &, const QVector<GatewayDatagram> &);
Result<QVector<UpnpService>> parseIgdDescription(const GatewayObservation &, const QUrl &,
                                                 const QByteArray &);
Result<QSet<QString>> parseUpnpActions(const QByteArray &);
class UpnpMappingProvider final : public IPortMappingProvider {
  public:
    UpnpMappingProvider(UpnpService, const GatewayObservation &, std::shared_ptr<IRouterHttpClient> = {});
    static Result<UpnpService> discover(const GatewayObservation &, IGatewayDatagrams &, IRouterHttpClient &,
                                        const TaskContext &);
    MappingProtocol protocol() const override { return MappingProtocol::Upnp; }
    Result<MappingInventory> inventory(const GatewayObservation &, const TaskContext &) override;
    Result<MappingLease> create(const GatewayObservation &, const MappingSpec &,
                                const TaskContext &) override;
    Result<MappingLease> renew(const GatewayObservation &, const MappingLease &,
                               const TaskContext &) override;
    Status remove(const GatewayObservation &, const MappingLease &, const TaskContext &) override;

  private:
    Result<QMap<QString, QString>> soap(const GatewayObservation &, const QString &,
                                        const QMap<QString, QString> &, const TaskContext &);
    Result<MappingEntry> specific(const GatewayObservation &, const MappingSpec &, const TaskContext &);
    UpnpService service_;
    QByteArray network_, profile_;
    std::shared_ptr<IRouterHttpClient> http_;
};
} // namespace netraxis
