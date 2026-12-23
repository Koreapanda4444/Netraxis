#pragma once
#include "GatewayObservation.h"
namespace netraxis {
struct GatewayDatagram {
    QByteArray payload;
    QHostAddress sender;
    quint16 port = 0;
};
class IGatewayDatagrams {
  public:
    virtual ~IGatewayDatagrams() = default;
    virtual Result<QVector<GatewayDatagram>> exchange(const GatewayObservation &, quint16 port,
                                                      const QByteArray &, bool multicastDiscovery,
                                                      const TaskContext &) = 0;
};
class NativeGatewayDatagrams final : public IGatewayDatagrams {
  public:
    Result<QVector<GatewayDatagram>> exchange(const GatewayObservation &, quint16, const QByteArray &, bool,
                                              const TaskContext &) override;
};
} // namespace netraxis
