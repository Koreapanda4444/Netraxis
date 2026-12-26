#include "ServiceReachability.h"
namespace netraxis {
ServiceReachability lanServiceReachability(const ListeningService &service, const PlatformSnapshot &s,
                                           const std::optional<IpAddress> &peer) {
    ServiceReachability r;
    r.scope = ServicePathScope::Lan;
    if (!service.validate()) {
        r.state = ReachabilityState::Blocked;
        r.reasons << "Invalid service definition.";
        return r;
    }
    bool loopbackOnly = true, stale = false;
    for (const auto &e : service.listeners) {
        if (e.binding == ListenerBinding::Loopback)
            continue;
        loopbackOnly = false;
        if (!e.fresh()) {
            stale = true;
            continue;
        }
        if (!s.interfaces.observations)
            continue;
        auto bound = IpAddress::parse(e.address).value();
        for (const auto &i : *s.interfaces.observations)
            if (i.value.operational == true && i.value.kind != InterfaceKind::Loopback &&
                i.evidence.freshness() == Freshness::Fresh)
                for (const auto &a : i.value.addresses) {
                    if (!a.address || a.address->isV4() != bound.isV4() || a.address->native().isLoopback() ||
                        a.address->native().isMulticast() || a.address->native().isNull() ||
                        (!a.address->isV4() && a.address->native().isLinkLocal()) ||
                        (e.binding == ListenerBinding::SpecificAddress && a.address->text() != e.address))
                        continue;
                    if (peer) {
                        auto subnet = IpSubnet::parse(a.address->text() + "/" + QString::number(a.prefix));
                        if (!subnet || !subnet.value().contains(*peer))
                            continue;
                        auto path = selectRoutePath(s, *peer, i.value.id);
                        if (!path.resolved()) {
                            r.reasons << "Return route to the LAN peer is unresolved.";
                            continue;
                        }
                    }
                    r.targets << ServiceProbeTarget{a.address->text(), e.port, e.transport, i.value.id};
                    r.evidence << e.evidence << i.evidence;
                }
    }
    auto firewall = linkServiceFirewall(service, s);
    r.reasons += firewall.limitations;
    if (loopbackOnly) {
        r.state = ReachabilityState::Blocked;
        r.reasons << "Every listener is loopback-only; LAN clients cannot address it.";
    } else if (r.targets.isEmpty()) {
        r.state =
            stale || !s.interfaces.observations ? ReachabilityState::Unknown : ReachabilityState::Blocked;
        r.reasons << "No fresh non-loopback binding on an operational LAN interface.";
    } else {
        r.state = ReachabilityState::Unknown;
        r.reasons << "Candidate LAN addresses are bound, but effective host firewall policy and a response "
                     "from a separate LAN client remain unverified.";
    }
    return r;
}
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
