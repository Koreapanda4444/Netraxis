#include "WindowsCom.h"
#include "WindowsPlatform.h"
#include "WindowsAddressDns.h"
#include "WindowsRouteChanges.h"
#include "platform/base/PrivilegeBroker.h"
#include "platform/base/FirewallCodec.h"
#include <QJsonDocument>
#include <QSet>
namespace netraxis {
namespace {
Result<FirewallSettings> firewallBaseline(WindowsPlatform &platform, const QString &nativeId,
                                          const TaskContext &context) {
    const QUuid owner(nativeId);
    if (owner.isNull())
        return Result<FirewallSettings>::failure(
            {ErrorCode::InvalidInput, "A firewall owner ID is required.", false, "windows_firewall"});
    auto inventory = platform.firewall(context);
    if (!inventory)
        return Result<FirewallSettings>::failure(inventory.error());
    FirewallSettings result{nativeId, owner, {}};
    QSet<QUuid> seen;
    for (const auto &record : inventory.value().value.rules)
        if (record.ownerTag == firewallOwnerTag(owner)) {
            auto rule = firewallFromMetadata(
                QJsonDocument::fromJson(record.native.value("description").toString().toUtf8()).object());
            if (!rule)
                return Result<FirewallSettings>::failure(rule.error());
            if (rule.value().ownerId != owner ||
                record.nativeId != firewallRuleName(owner, rule.value().id) ||
                !record.application.isEmpty() || !record.enabled ||
                record.native.value("profiles").toInt() != NET_FW_PROFILE2_ALL ||
                seen.contains(rule.value().id))
                return Result<FirewallSettings>::failure(
                    {ErrorCode::Conflict,
                     "A managed firewall rule has external or unsupported filters. Automatic replacement is "
                     "blocked.",
                     false, "windows_firewall"});
            auto value = rule.value();
            value.ports.clear();
            if (record.localPorts != "*" && !record.localPorts.isEmpty())
                for (const auto &port : record.localPorts.split(',')) {
                    bool ok = false;
                    int p = port.toInt(&ok);
                    if (!ok || p < 1 || p > 65535)
                        return Result<FirewallSettings>::failure(
                            {ErrorCode::Unsupported,
                             "Native firewall port ranges cannot be restored by this rule editor.", false,
                             "windows_firewall"});
                    value.ports.push_back(quint16(p));
                }
            value.transport.reset();
            if (record.protocol == "6")
                value.transport = Transport::Tcp;
            else if (record.protocol == "17")
                value.transport = Transport::Udp;
            else if (record.protocol != "256")
                return Result<FirewallSettings>::failure({ErrorCode::Unsupported,
                                                          "This native firewall protocol cannot be restored.",
                                                          false, "windows_firewall"});
            value.action = record.action == "allow" ? RuleAction::Allow : RuleAction::Deny;
            value.direction = record.direction == "inbound" ? Direction::Inbound : Direction::Outbound;
            value.peers.clear();
            const auto peers = record.native.value("remote_addresses").toString();
            if (peers != "*" && !peers.isEmpty())
                for (auto peer : peers.split(',')) {
                    if (!peer.contains('/'))
                        peer += peer.contains(':') ? "/128" : "/32";
                    auto prefix = IpSubnet::parse(peer);
                    if (!prefix)
                        return Result<FirewallSettings>::failure(
                            {ErrorCode::Unsupported,
                             "Native firewall address filters cannot be restored by this rule editor.", false,
                             "windows_firewall"});
                    value.peers.push_back(prefix.value());
                }
            seen.insert(value.id);
            result.rules.push_back(value);
        }
    return Result<FirewallSettings>::success(result);
}
Status writeFirewall(WindowsPlatform &platform, const PlatformChange &change, const PrivilegePermit &permit,
                     const TaskContext &context) {
    const auto &desired = std::get<FirewallSettings>(change.value);
    auto before = firewallBaseline(platform, desired.interfaceNativeId, context);
    if (!before)
        return Status::failure(before.error());
    auto inventory = platform.firewall(context);
    if (!inventory)
        return Status::failure(inventory.error());
    for (const auto &rule : desired.rules)
        for (const auto &existing : inventory.value().value.rules)
            if (existing.nativeId == firewallRuleName(desired.ownerId, rule.id) &&
                existing.ownerTag != firewallOwnerTag(desired.ownerId))
                return Status::failure({ErrorCode::Conflict, "A firewall rule name belongs to another owner.",
                                        false, "windows_firewall"});
    ComApartment apartment;
    if (!apartment.valid())
        return Status::failure(comError(apartment.status, "Initialize firewall COM"));
    ComPtr<INetFwPolicy2> policy;
    HRESULT code = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                    __uuidof(INetFwPolicy2), reinterpret_cast<void **>(policy.address()));
    if (FAILED(code))
        return Status::failure(comError(code, "Open firewall policy"));
    ComPtr<INetFwRules> rules;
    code = policy->get_Rules(rules.address());
    if (FAILED(code))
        return Status::failure(comError(code, "Open firewall rules"));
    auto ready = context.check();
    if (!ready)
        return ready;
    auto approved = permit.consume(change, platform.descriptor().hostIdentity);
    if (!approved)
        return approved;
    QSet<QUuid> keep;
    for (const auto &value : desired.rules) {
        ready = context.check();
        if (!ready)
            return ready;
        ComPtr<INetFwRule> rule;
        code = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, __uuidof(INetFwRule),
                                reinterpret_cast<void **>(rule.address()));
        if (FAILED(code))
            return Status::failure(comError(code, "Create firewall rule"));
        ScopedBstr name(firewallRuleName(desired.ownerId, value.id)),
            group(firewallOwnerTag(desired.ownerId)),
            description(
                QString::fromUtf8(QJsonDocument(firewallMetadata(value)).toJson(QJsonDocument::Compact)));
        QStringList portList, peerList;
        for (auto p : value.ports)
            portList.push_back(QString::number(p));
        for (const auto &p : value.peers)
            peerList.push_back(p.text());
        ScopedBstr ports(portList.isEmpty() ? "*" : portList.join(',')),
            peers(peerList.isEmpty() ? "*" : peerList.join(',')), any("*");
        HRESULT settings[] = {
            rule->put_Name(name.value),
            rule->put_Grouping(group.value),
            rule->put_Description(description.value),
            rule->put_Protocol(value.transport ? (*value.transport == Transport::Tcp ? NET_FW_IP_PROTOCOL_TCP
                                                                                     : NET_FW_IP_PROTOCOL_UDP)
                                               : NET_FW_IP_PROTOCOL_ANY),
            rule->put_Direction(value.direction == Direction::Inbound ? NET_FW_RULE_DIR_IN
                                                                      : NET_FW_RULE_DIR_OUT),
            rule->put_Action(value.action == RuleAction::Allow ? NET_FW_ACTION_ALLOW : NET_FW_ACTION_BLOCK),
            rule->put_Profiles(NET_FW_PROFILE2_ALL),
            rule->put_RemoteAddresses(peers.value),
            rule->put_Enabled(VARIANT_TRUE)};
        for (auto status : settings)
            if (FAILED(status))
                return Status::failure(comError(status, "Configure firewall rule"));
        if (value.transport) {
            code = rule->put_LocalPorts(ports.value);
            if (FAILED(code))
                return Status::failure(comError(code, "Configure firewall ports"));
            code = rule->put_RemotePorts(any.value);
            if (FAILED(code))
                return Status::failure(comError(code, "Configure firewall remote ports"));
        }
        code = rules->Add(rule.value);
        if (FAILED(code))
            return Status::failure(comError(code, "Apply firewall rule"));
        keep.insert(value.id);
    }
    for (const auto &old : before.value().rules)
        if (!keep.contains(old.id)) {
            ready = context.check();
            if (!ready)
                return ready;
            ScopedBstr name(firewallRuleName(desired.ownerId, old.id));
            code = rules->Remove(name.value);
            if (FAILED(code))
                return Status::failure(comError(code, "Remove managed firewall rule"));
        }
    return success();
}
} // namespace
Result<PlatformChangeValue> WindowsPlatform::configuration(PlatformFeature feature, const QString &nativeId,
                                                           const TaskContext &context) {
    if (feature == PlatformFeature::RouteWrite)
        return windowsRouteConfiguration(*this, nativeId, context);
    if (feature == PlatformFeature::FirewallWrite) {
        auto baseline = firewallBaseline(*this, nativeId, context);
        return baseline ? Result<PlatformChangeValue>::success(baseline.value())
                        : Result<PlatformChangeValue>::failure(baseline.error());
    }
    return windowsAddressDnsConfiguration(*this, feature, nativeId, context);
}
Status WindowsPlatform::apply(const PlatformChange &change, const PrivilegePermit &permit,
                              const TaskContext &context) {
    auto valid = change.validate();
    if (!valid)
        return valid;
    auto ready = context.check();
    if (!ready)
        return ready;
    auto capability =
        evaluateCapability(change.feature(), featureState(change.feature()), currentPermissions());
    if (!capability.canWrite)
        return Status::failure({ErrorCode::PermissionDenied, capability.state.reason, false, "windows"});
    if (change.feature() == PlatformFeature::RouteWrite)
        return windowsApplyRoutes(*this, change, permit, context);
    if (change.feature() == PlatformFeature::FirewallWrite)
        return writeFirewall(*this, change, permit, context);
    return windowsApplyAddressDns(*this, change, permit, context);
}
} // namespace netraxis
