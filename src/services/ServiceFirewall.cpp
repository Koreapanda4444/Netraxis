#include "ServiceFirewall.h"
#include <QRegularExpression>
namespace netraxis {
FieldMatch matchFirewallPorts(const QString &text, quint16 port) {
    if (text.isEmpty())
        return FieldMatch::Unknown;
    if (text == "*" || text.compare("any", Qt::CaseInsensitive) == 0)
        return FieldMatch::Match;
    if (text.size() > 8192)
        return FieldMatch::Unknown;
    auto pieces = text.split(',');
    if (pieces.size() > 256)
        return FieldMatch::Unknown;
    bool unknown = false;
    static const QRegularExpression pattern("^([0-9]{1,5})(?:-([0-9]{1,5}))?$");
    for (const auto &p : pieces) {
        auto m = pattern.match(p.trimmed());
        if (!m.hasMatch()) {
            unknown = true;
            continue;
        }
        int first = m.captured(1).toInt(), last = m.captured(2).isEmpty() ? first : m.captured(2).toInt();
        if (first < 1 || last > 65535 || last < first) {
            unknown = true;
            continue;
        }
        if (port >= first && port <= last)
            return FieldMatch::Match;
    }
    return unknown ? FieldMatch::Unknown : FieldMatch::Mismatch;
}
ServiceFirewallAssessment linkServiceFirewall(const ListeningService &service, const PlatformSnapshot &s) {
    ServiceFirewallAssessment a;
    if (!service.validate() || !s.firewall.observations) {
        a.limitations << "Host firewall inventory unavailable; effective inbound policy is unknown.";
        return a;
    }
    for (const auto &o : *s.firewall.observations) {
        if (o.evidence.freshness() != Freshness::Fresh)
            continue;
        a.inventoryAvailable = true;
        for (const auto &r : o.value.rules) {
            if (!r.enabled || r.direction.compare("inbound", Qt::CaseInsensitive) != 0)
                continue;
            for (const auto &e : service.listeners) {
                auto protocol = r.protocol.toLower();
                bool recognized = protocol == "tcp" || protocol == "udp" || protocol == "6" ||
                                  protocol == "17" || protocol == "256" || protocol == "any" ||
                                  protocol == "all" || protocol == "*";
                if ((protocol == "tcp" || protocol == "6") && e.transport != Transport::Tcp)
                    continue;
                if ((protocol == "udp" || protocol == "17") && e.transport != Transport::Udp)
                    continue;
                auto ports = matchFirewallPorts(r.localPorts, e.port);
                if (ports == FieldMatch::Mismatch)
                    continue;
                bool app = !r.application.isEmpty() && e.processVisible && !e.executable.isEmpty() &&
                           QString::compare(r.application, e.executable,
                                            s.capabilities.platform.kind == BackendKind::Windows
                                                ? Qt::CaseInsensitive
                                                : Qt::CaseSensitive) == 0;
                if (!r.application.isEmpty() && !app)
                    continue;
                FirewallServiceLink link;
                link.endpointId = e.id;
                link.nativeRuleId = r.nativeId;
                link.name = r.name;
                link.action = r.action;
                link.ownerTag = r.ownerTag;
                link.applicationMatched = app;
                link.portMatched = ports == FieldMatch::Match;
                link.evidence = o.evidence;
                if (!recognized)
                    link.unresolvedConditions << "Protocol expression is not normalized.";
                if (ports == FieldMatch::Unknown)
                    link.unresolvedConditions << "Port expression is unknown.";
                link.unresolvedConditions << "Active profile, interface, remote peer scope and rule ordering "
                                             "must be evaluated by the OS.";
                a.candidates << link;
                if (a.candidates.size() > 4096) {
                    a.candidates.resize(4096);
                    a.limitations << "Candidate rule list truncated.";
                    return a;
                }
            }
        }
    }
    a.limitations << "Matching rules are evidence of configuration, not an effective allow/deny verdict. "
                     "Other rules and platform filters may override them.";
    return a;
}
} // namespace netraxis
