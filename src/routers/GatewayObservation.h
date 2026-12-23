#pragma once
#include "RouterAdapter.h"
namespace netraxis {
struct GatewayObservation {
    RouterCall call;
    IpAddress gateway, source;
    QUuid interfaceId;
    QString interfaceName;
    Evidence evidence;
    Status validate() const;
};
Result<GatewayObservation> observeGateway(const PlatformSnapshot &, const RouterCall &);
} // namespace netraxis
