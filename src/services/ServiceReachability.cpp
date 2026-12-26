#include "ServiceReachability.h"
namespace netraxis {
ServiceReachability localServiceReachability(const ListeningService &service, const PlatformSnapshot &s) {
    ServiceReachability r;
    r.scope = ServicePathScope::Local;
    if (!service.validate()) {
        r.state = ReachabilityState::Blocked;
        r.reasons << "Invalid service definition.";
        return r;
    }
    bool stale = false;
    for (const auto &e : service.listeners) {
        if (!e.fresh()) {
            stale = true;
            continue;
        }
        r.evidence << e.evidence;
        auto ip = IpAddress::parse(e.address).value();
        if (e.binding == ListenerBinding::Wildcard) {
            r.targets << ServiceProbeTarget{ip.isV4() ? "127.0.0.1" : "::1", e.port, e.transport, {}};
            if (!ip.isV4() && !e.ipv6Only.has_value())
                r.reasons << "IPv6 wildcard dual-stack behavior is unknown; IPv4 is evaluated separately.";
        } else if (e.binding == ListenerBinding::Loopback)
            r.targets << ServiceProbeTarget{e.address, e.port, e.transport, {}};
        else if (s.interfaces.observations)
            for (const auto &i : *s.interfaces.observations)
                if (i.evidence.freshness() == Freshness::Fresh && i.value.operational == true)
                    for (const auto &a : i.value.addresses)
                        if (a.address && a.address->text() == e.address)
                            r.targets << ServiceProbeTarget{e.address, e.port, e.transport, i.value.id};
    }
    r.state = !r.targets.isEmpty()                  ? ReachabilityState::Eligible
              : stale || !s.interfaces.observations ? ReachabilityState::Unknown
                                                    : ReachabilityState::Blocked;
    r.reasons << (!r.targets.isEmpty() ? "Fresh native bindings provide local probe targets. An actual "
                                         "connection is required to verify a response."
                                       : "No current local binding address can be established.");
    r.reasons << "A listener observation does not establish application health. UDP requires an "
                 "application-specific response contract.";
    return r;
}
} // namespace netraxis
