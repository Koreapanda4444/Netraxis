#pragma once
#include "NetworkPlatform.h"
#include <QJsonArray>
namespace netraxis {
inline QString firewallOwnerTag(const QUuid &owner) {
    return "Netraxis/" + owner.toString(QUuid::WithoutBraces);
}
inline QString firewallRuleName(const QUuid &owner, const QUuid &id) {
    return "Netraxis:" + owner.toString(QUuid::WithoutBraces) + ":" + id.toString(QUuid::WithoutBraces);
}
inline QJsonObject firewallMetadata(const FirewallRule &rule) {
    QJsonArray ports, peers;
    for (auto p : rule.ports)
        ports.append(p);
    for (const auto &p : rule.peers)
        peers.append(p.text());
    return {{"netraxis", 1},
            {"id", rule.id.toString(QUuid::WithoutBraces)},
            {"owner", rule.ownerId.toString(QUuid::WithoutBraces)},
            {"name", rule.name},
            {"action", int(rule.action)},
            {"direction", int(rule.direction)},
            {"protocol", rule.transport ? int(*rule.transport) : -1},
            {"ports", ports},
            {"peers", peers}};
}
inline Result<FirewallRule> firewallFromMetadata(const QJsonObject &o) {
    auto invalid = []() {
        return Result<FirewallRule>::failure(
            {ErrorCode::CorruptData, "The managed firewall metadata is invalid.", false, "firewall"});
    };
    if (o.value("netraxis").toInt() != 1)
        return invalid();
    FirewallRule rule;
    rule.id = QUuid(o.value("id").toString());
    rule.ownerId = QUuid(o.value("owner").toString());
    rule.name = o.value("name").toString();
    rule.action = static_cast<RuleAction>(o.value("action").toInt(-1));
    rule.direction = static_cast<Direction>(o.value("direction").toInt(-1));
    auto protocol = o.value("protocol").toInt(-1);
    if (protocol >= 0)
        rule.transport = static_cast<Transport>(protocol);
    if (!o.value("ports").isArray() || !o.value("peers").isArray())
        return invalid();
    for (const auto &v : o.value("ports").toArray()) {
        int p = v.toInt();
        if (p < 1 || p > 65535)
            return invalid();
        rule.ports.push_back(quint16(p));
    }
    for (const auto &v : o.value("peers").toArray()) {
        auto prefix = IpSubnet::parse(v.toString());
        if (!prefix)
            return invalid();
        rule.peers.push_back(prefix.value());
    }
    if (!rule.validate() || rule.ownerId.isNull())
        return invalid();
    return Result<FirewallRule>::success(rule);
}
} // namespace netraxis
