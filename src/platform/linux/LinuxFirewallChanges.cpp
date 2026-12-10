#include "LinuxFirewall.h"
#include "LinuxAddresses.h"
#include "platform/base/PrivilegeBroker.h"
#include "platform/base/FirewallCodec.h"
#include <QJsonDocument>
#include <QJsonArray>
#include <QSet>
#include <arpa/inet.h>
namespace netraxis {
namespace {
QByteArray number(quint32 value) { return nativeBytes(htonl(value)); }
QByteArray string(const QString &value) { return value.toUtf8() + '\0'; }
QString text(const QVector<NetlinkAttribute> &attrs, quint16 key) {
    return QString::fromUtf8(netlinkAttributeValue(attrs, key).split('\0').value(0));
}
QString tableName(const QUuid &owner) { return "netraxis_" + owner.toString(QUuid::Id128); }
QByteArray expression(const QString &name, const QByteArray &data) {
    return netlinkAttribute(NFTA_LIST_ELEM | NLA_F_NESTED,
                            netlinkAttribute(NFTA_EXPR_NAME, string(name)) +
                                netlinkAttribute(NFTA_EXPR_DATA | NLA_F_NESTED, data));
}
QByteArray meta(quint32 key) {
    return expression("meta", netlinkAttribute(NFTA_META_DREG, number(NFT_REG_1)) +
                                  netlinkAttribute(NFTA_META_KEY, number(key)));
}
QByteArray compare(const QByteArray &bytes) {
    return expression(
        "cmp", netlinkAttribute(NFTA_CMP_SREG, number(NFT_REG_1)) +
                   netlinkAttribute(NFTA_CMP_OP, number(NFT_CMP_EQ)) +
                   netlinkAttribute(NFTA_CMP_DATA | NLA_F_NESTED, netlinkAttribute(NFTA_DATA_VALUE, bytes)));
}
QByteArray payload(quint32 base, quint32 offset, quint32 length) {
    return expression("payload", netlinkAttribute(NFTA_PAYLOAD_DREG, number(NFT_REG_1)) +
                                     netlinkAttribute(NFTA_PAYLOAD_BASE, number(base)) +
                                     netlinkAttribute(NFTA_PAYLOAD_OFFSET, number(offset)) +
                                     netlinkAttribute(NFTA_PAYLOAD_LEN, number(length)));
}
Result<QByteArray> expressions(const FirewallRule &rule) {
    if (rule.name.toUtf8().size() > 48 || rule.ports.size() > 1 || rule.peers.size() > 1)
        return Result<QByteArray>::failure({ErrorCode::Unsupported,
                                            "The nftables adapter supports rule names up to 48 UTF-8 bytes "
                                            "and at most one local port and peer prefix per rule.",
                                            false, "linux_firewall"});
    QByteArray result;
    if (rule.transport) {
        result += meta(NFT_META_L4PROTO);
        result += compare(QByteArray(1, char(*rule.transport == Transport::Tcp ? IPPROTO_TCP : IPPROTO_UDP)));
    }
    if (!rule.ports.isEmpty()) {
        result += payload(NFT_PAYLOAD_TRANSPORT_HEADER, rule.direction == Direction::Inbound ? 2 : 0, 2);
        auto port = htons(rule.ports[0]);
        result += compare(nativeBytes(port));
    }
    if (!rule.peers.isEmpty()) {
        const auto &prefix = rule.peers[0];
        bool v4 = prefix.network().isV4();
        result += meta(NFT_META_NFPROTO);
        result += compare(QByteArray(1, char(v4 ? NFPROTO_IPV4 : NFPROTO_IPV6)));
        const quint32 length = v4 ? 4 : 16;
        result += payload(NFT_PAYLOAD_NETWORK_HEADER,
                          v4 ? (rule.direction == Direction::Inbound ? 12 : 16)
                             : (rule.direction == Direction::Inbound ? 8 : 24),
                          length);
        QByteArray mask(int(length), '\0');
        for (int i = 0; i < int(length); ++i) {
            int bits = qBound(0, prefix.prefix() - i * 8, 8);
            mask[i] = char(bits ? 0xffu << (8 - bits) : 0);
        }
        auto data =
            netlinkAttribute(NFTA_BITWISE_SREG, number(NFT_REG_1)) +
            netlinkAttribute(NFTA_BITWISE_DREG, number(NFT_REG_1)) +
            netlinkAttribute(NFTA_BITWISE_LEN, number(length)) +
            netlinkAttribute(NFTA_BITWISE_OP, number(NFT_BITWISE_BOOL)) +
            netlinkAttribute(NFTA_BITWISE_MASK | NLA_F_NESTED, netlinkAttribute(NFTA_DATA_VALUE, mask)) +
            netlinkAttribute(NFTA_BITWISE_XOR | NLA_F_NESTED,
                             netlinkAttribute(NFTA_DATA_VALUE, QByteArray(int(length), '\0')));
        result += expression("bitwise", data);
        result += compare(linuxAddressBytes(prefix.network()));
    }
    result += expression(
        "immediate",
        netlinkAttribute(NFTA_IMMEDIATE_DREG, number(NFT_REG_VERDICT)) +
            netlinkAttribute(
                NFTA_IMMEDIATE_DATA | NLA_F_NESTED,
                netlinkAttribute(
                    NFTA_DATA_VERDICT | NLA_F_NESTED,
                    netlinkAttribute(NFTA_VERDICT_CODE,
                                     number(rule.action == RuleAction::Allow ? NF_ACCEPT : NF_DROP)))));
    return Result<QByteArray>::success(result);
}
Result<QJsonObject> dataMap(const QByteArray &bytes, bool verdict = false) {
    auto attrs = netlinkAttributes(bytes);
    if (!attrs)
        return Result<QJsonObject>::failure(attrs.error());
    QJsonObject map;
    for (const auto &a : attrs.value()) {
        if (a.type == NFTA_DATA_VERDICT && !verdict) {
            auto value = dataMap(a.value, true);
            if (!value)
                return value;
            map.insert(QString::number(a.type), value.value());
        } else
            map.insert(QString::number(a.type), QString::fromLatin1(a.value.toHex()));
    }
    return Result<QJsonObject>::success(map);
}
Result<QJsonArray> canonical(const QByteArray &bytes) {
    auto list = netlinkAttributes(bytes);
    if (!list)
        return Result<QJsonArray>::failure(list.error());
    QJsonArray result;
    for (const auto &entry : list.value()) {
        auto parts = netlinkAttributes(entry.value);
        if (!parts)
            return Result<QJsonArray>::failure(parts.error());
        auto name = text(parts.value(), NFTA_EXPR_NAME);
        auto attrs = netlinkAttributes(netlinkAttributeValue(parts.value(), NFTA_EXPR_DATA));
        if (!attrs)
            return Result<QJsonArray>::failure(attrs.error());
        QJsonObject data;
        for (const auto &a : attrs.value()) {
            bool nested =
                (name == "cmp" && a.type == NFTA_CMP_DATA) ||
                (name == "bitwise" && (a.type == NFTA_BITWISE_MASK || a.type == NFTA_BITWISE_XOR)) ||
                (name == "immediate" && a.type == NFTA_IMMEDIATE_DATA);
            if (nested) {
                auto value = dataMap(a.value);
                if (!value)
                    return Result<QJsonArray>::failure(value.error());
                data.insert(QString::number(a.type), value.value());
            } else
                data.insert(QString::number(a.type), QString::fromLatin1(a.value.toHex()));
        }
        result.append(QJsonObject{{"name", name}, {"data", data}});
    }
    return Result<QJsonArray>::success(result);
}
QByteArray metadata(const FirewallRule &rule) {
    QJsonObject data{{"i", rule.id.toString(QUuid::WithoutBraces)},
                     {"n", rule.name},
                     {"a", int(rule.action)},
                     {"d", int(rule.direction)},
                     {"p", rule.transport ? int(*rule.transport) : -1}};
    if (!rule.ports.isEmpty())
        data.insert("l", rule.ports[0]);
    if (!rule.peers.isEmpty())
        data.insert("r", rule.peers[0].text());
    return QJsonDocument(data).toJson(QJsonDocument::Compact);
}
Result<FirewallRule> decode(const QByteArray &bytes, const QUuid &owner) {
    auto doc = QJsonDocument::fromJson(bytes);
    if (!doc.isObject())
        return Result<FirewallRule>::failure(linuxError(EBADMSG, "Managed firewall metadata"));
    const auto o = doc.object();
    FirewallRule rule;
    rule.ownerId = owner;
    rule.id = QUuid(o.value("i").toString());
    rule.name = o.value("n").toString();
    rule.action = static_cast<RuleAction>(o.value("a").toInt(-1));
    rule.direction = static_cast<Direction>(o.value("d").toInt(-1));
    int protocol = o.value("p").toInt(-1);
    if (protocol >= 0)
        rule.transport = static_cast<Transport>(protocol);
    if (o.contains("l")) {
        auto port = o.value("l").toInt();
        if (port < 1 || port > 65535)
            return Result<FirewallRule>::failure(linuxError(EBADMSG, "Managed firewall port"));
        rule.ports.push_back(quint16(port));
    }
    if (o.contains("r")) {
        auto prefix = IpSubnet::parse(o.value("r").toString());
        if (!prefix)
            return Result<FirewallRule>::failure(prefix.error());
        rule.peers.push_back(prefix.value());
    }
    if (!rule.validate() || !expressions(rule))
        return Result<FirewallRule>::failure(linuxError(EBADMSG, "Managed firewall rule"));
    return Result<FirewallRule>::success(rule);
}
QByteArray nftPayload(const QByteArray &attributes) {
    nfgenmsg header{};
    header.nfgen_family = NFPROTO_INET;
    header.version = NFNETLINK_V0;
    return nativeBytes(header) + attributes;
}
} // namespace
Result<PlatformChangeValue> linuxFirewallConfiguration(LinuxPlatform &, const QString &id,
                                                       const TaskContext &context) {
    QUuid owner(id);
    if (owner.isNull())
        return Result<PlatformChangeValue>::failure(linuxError(EINVAL, "Firewall owner ID"));
    auto snapshot = linuxNftSnapshot(context);
    if (!snapshot)
        return Result<PlatformChangeValue>::failure(snapshot.error());
    const auto name = tableName(owner);
    bool exists = false;
    FirewallSettings result{id, owner, {}};
    for (const auto &message : snapshot.value().tables) {
        auto header = nativeValue<nfgenmsg>(message.payload);
        auto attrs = netlinkAttributes(message.payload.mid(sizeof(nfgenmsg)));
        if (!header || !attrs)
            return Result<PlatformChangeValue>::failure(linuxError(EBADMSG, "Firewall table"));
        if (header->nfgen_family == NFPROTO_INET && text(attrs.value(), NFTA_TABLE_NAME) == name) {
            if (netlinkAttributeValue(attrs.value(), NFTA_TABLE_USERDATA) != firewallOwnerTag(owner).toUtf8())
                return Result<PlatformChangeValue>::failure(
                    {ErrorCode::Conflict, "The nftables table is owned by another application.", false,
                     "linux_firewall"});
            exists = true;
        }
    }
    if (!exists)
        return Result<PlatformChangeValue>::success(result);
    QSet<QString> chains;
    for (const auto &message : snapshot.value().chains) {
        auto header = nativeValue<nfgenmsg>(message.payload);
        auto attrs = netlinkAttributes(message.payload.mid(sizeof(nfgenmsg)));
        if (!header || !attrs)
            return Result<PlatformChangeValue>::failure(linuxError(EBADMSG, "Firewall chain"));
        if (header->nfgen_family != NFPROTO_INET || text(attrs.value(), NFTA_CHAIN_TABLE) != name)
            continue;
        auto chain = text(attrs.value(), NFTA_CHAIN_NAME);
        auto hook = netlinkAttributes(netlinkAttributeValue(attrs.value(), NFTA_CHAIN_HOOK));
        auto policy = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), NFTA_CHAIN_POLICY));
        if (!hook || !policy || ntohl(*policy) != NF_ACCEPT ||
            text(attrs.value(), NFTA_CHAIN_TYPE) != "filter" || (chain != "input" && chain != "output"))
            return Result<PlatformChangeValue>::failure(
                {ErrorCode::Conflict, "The managed nftables chains have external configuration.", false,
                 "linux_firewall"});
        auto numberValue = nativeValue<quint32>(netlinkAttributeValue(hook.value(), NFTA_HOOK_HOOKNUM)),
             priority = nativeValue<quint32>(netlinkAttributeValue(hook.value(), NFTA_HOOK_PRIORITY));
        if (!numberValue || !priority ||
            ntohl(*numberValue) != (chain == "input" ? NF_INET_LOCAL_IN : NF_INET_LOCAL_OUT) ||
            ntohl(*priority) != 0)
            return Result<PlatformChangeValue>::failure(linuxError(EINVAL, "Managed firewall hook"));
        chains.insert(chain);
    }
    if (chains.size() != 2)
        return Result<PlatformChangeValue>::failure(linuxError(EINVAL, "Managed firewall chain set"));
    QSet<QUuid> ids;
    for (const auto &message : snapshot.value().rules) {
        auto header = nativeValue<nfgenmsg>(message.payload);
        auto attrs = netlinkAttributes(message.payload.mid(sizeof(nfgenmsg)));
        if (!header || !attrs)
            return Result<PlatformChangeValue>::failure(linuxError(EBADMSG, "Firewall rule"));
        if (header->nfgen_family != NFPROTO_INET || text(attrs.value(), NFTA_RULE_TABLE) != name)
            continue;
        auto rule = decode(netlinkAttributeValue(attrs.value(), NFTA_RULE_USERDATA), owner);
        if (!rule)
            return Result<PlatformChangeValue>::failure(rule.error());
        auto expected = expressions(rule.value());
        auto actualCanonical = canonical(netlinkAttributeValue(attrs.value(), NFTA_RULE_EXPRESSIONS)),
             expectedCanonical = canonical(expected.value());
        if (!actualCanonical || !expectedCanonical || actualCanonical.value() != expectedCanonical.value() ||
            text(attrs.value(), NFTA_RULE_CHAIN) !=
                (rule.value().direction == Direction::Inbound ? "input" : "output") ||
            ids.contains(rule.value().id))
            return Result<PlatformChangeValue>::failure(
                {ErrorCode::Conflict,
                 "A managed nftables rule was changed externally. Automatic replacement is blocked.", false,
                 "linux_firewall"});
        ids.insert(rule.value().id);
        result.rules.push_back(rule.value());
    }
    return Result<PlatformChangeValue>::success(result);
}
Status linuxApplyFirewall(LinuxPlatform &platform, const PlatformChange &change,
                          const PrivilegePermit &permit, const TaskContext &context) {
    const auto &desired = std::get<FirewallSettings>(change.value);
    if (desired.rules.size() > 128)
        return Status::failure(linuxError(EOVERFLOW, "Owned firewall rule limit"));
    auto before = linuxFirewallConfiguration(platform, desired.interfaceNativeId, context);
    if (!before)
        return Status::failure(before.error());
    auto snapshot = linuxNftSnapshot(context);
    if (!snapshot)
        return Status::failure(snapshot.error());
    auto name = tableName(desired.ownerId);
    bool exists = false;
    for (const auto &message : snapshot.value().tables) {
        auto header = nativeValue<nfgenmsg>(message.payload);
        auto attrs = netlinkAttributes(message.payload.mid(sizeof(nfgenmsg)));
        if (header && attrs && header->nfgen_family == NFPROTO_INET &&
            text(attrs.value(), NFTA_TABLE_NAME) == name)
            exists = true;
    }
    QVector<NetlinkCommand> commands;
    auto command = [&](quint16 type, quint16 flags, const QByteArray &data) {
        commands.push_back({quint16((NFNL_SUBSYS_NFTABLES << 8) | type), flags, nftPayload(data)});
    };
    auto table = netlinkAttribute(NFTA_TABLE_NAME, string(name));
    if (exists)
        command(NFT_MSG_DELTABLE, 0, table);
    if (!desired.rules.isEmpty()) {
        command(NFT_MSG_NEWTABLE, NLM_F_CREATE | NLM_F_EXCL,
                table + netlinkAttribute(NFTA_TABLE_USERDATA, firewallOwnerTag(desired.ownerId).toUtf8()));
        for (const auto &chain : {QString("input"), QString("output")}) {
            auto hook = netlinkAttribute(NFTA_HOOK_HOOKNUM,
                                         number(chain == "input" ? NF_INET_LOCAL_IN : NF_INET_LOCAL_OUT)) +
                        netlinkAttribute(NFTA_HOOK_PRIORITY, number(0));
            command(NFT_MSG_NEWCHAIN, NLM_F_CREATE | NLM_F_EXCL,
                    netlinkAttribute(NFTA_CHAIN_TABLE, string(name)) +
                        netlinkAttribute(NFTA_CHAIN_NAME, string(chain)) +
                        netlinkAttribute(NFTA_CHAIN_TYPE, string("filter")) +
                        netlinkAttribute(NFTA_CHAIN_HOOK | NLA_F_NESTED, hook) +
                        netlinkAttribute(NFTA_CHAIN_POLICY, number(NF_ACCEPT)));
        }
        for (const auto &rule : desired.rules) {
            auto data = expressions(rule);
            if (!data)
                return Status::failure(data.error());
            auto info = metadata(rule);
            if (info.size() > 256)
                return Status::failure(linuxError(EOVERFLOW, "Managed firewall metadata size"));
            command(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND,
                    netlinkAttribute(NFTA_RULE_TABLE, string(name)) +
                        netlinkAttribute(NFTA_RULE_CHAIN,
                                         string(rule.direction == Direction::Inbound ? "input" : "output")) +
                        netlinkAttribute(NFTA_RULE_EXPRESSIONS | NLA_F_NESTED, data.value()) +
                        netlinkAttribute(NFTA_RULE_USERDATA, info));
        }
    }
    auto ready = context.check();
    if (!ready)
        return ready;
    auto approved = permit.consume(change, platform.descriptor().hostIdentity);
    if (!approved)
        return approved;
    return Netlink::batch(NETLINK_NETFILTER, commands, context);
}
} // namespace netraxis
