#pragma once
#include "ServiceFirewall.h"
#include "topology/RoutePath.h"
namespace netraxis {
enum class ServicePathScope { Local, Lan, Internet };
enum class ReachabilityState { Blocked, Eligible, Unknown, Verified };
struct ServiceProbeTarget {
    QString address;
    quint16 port = 0;
    Transport transport = Transport::Tcp;
    QUuid interfaceId;
};
struct ServiceReachability {
    ServicePathScope scope = ServicePathScope::Local;
    ReachabilityState state = ReachabilityState::Unknown;
    QVector<ServiceProbeTarget> targets;
    QVector<Evidence> evidence;
    QStringList reasons;
};
ServiceReachability localServiceReachability(const ListeningService &, const PlatformSnapshot &);
ServiceReachability lanServiceReachability(const ListeningService &, const PlatformSnapshot &,
                                           const std::optional<IpAddress> &peer = {});
} // namespace netraxis
