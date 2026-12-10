#include "LinuxFirewall.h"
#include "platform/base/NativeSupport.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <arpa/inet.h>
#include <QtEndian>
namespace netraxis {
namespace {
Result<QVector<NetlinkMessage>> dump(quint16 operation, const TaskContext &context) {
    nfgenmsg header{};
    header.nfgen_family = AF_UNSPEC;
    header.version = NFNETLINK_V0;
    return Netlink::request(NETLINK_NETFILTER, quint16((NFNL_SUBSYS_NFTABLES << 8) | operation), NLM_F_DUMP,
                            nativeBytes(header), context);
}
QString text(const QVector<NetlinkAttribute> &attrs, quint16 key) {
    return QString::fromUtf8(netlinkAttributeValue(attrs, key).split('\0').value(0));
}
} // namespace
Result<LinuxNftSnapshot> linuxNftSnapshot(const TaskContext &context) {
    auto tables = dump(NFT_MSG_GETTABLE, context);
    if (!tables)
        return Result<LinuxNftSnapshot>::failure(tables.error());
    auto chains = dump(NFT_MSG_GETCHAIN, context);
    if (!chains)
        return Result<LinuxNftSnapshot>::failure(chains.error());
    auto rules = dump(NFT_MSG_GETRULE, context);
    if (!rules)
        return Result<LinuxNftSnapshot>::failure(rules.error());
    return Result<LinuxNftSnapshot>::success({tables.value(), chains.value(), rules.value()});
}
Result<Observation<FirewallInventory>> linuxFirewallInventory(const PlatformDescriptor &platform,
                                                              const TaskContext &context) {
    auto snapshot = linuxNftSnapshot(context);
    if (!snapshot)
        return Result<Observation<FirewallInventory>>::failure(snapshot.error());
    FirewallInventory result;
    QHash<QString, QString> owners;
    QJsonArray tables;
    for (const auto &message : snapshot.value().tables) {
        auto header = nativeValue<nfgenmsg>(message.payload);
        if (!header)
            return Result<Observation<FirewallInventory>>::failure(
                linuxError(EBADMSG, "nftables table header"));
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(nfgenmsg))));
        if (!attrs)
            return Result<Observation<FirewallInventory>>::failure(attrs.error());
        auto name = text(attrs.value(), NFTA_TABLE_NAME);
        auto owner = QString::fromUtf8(netlinkAttributeValue(attrs.value(), NFTA_TABLE_USERDATA));
        owners.insert(QString::number(header->nfgen_family) + "/" + name, owner);
        tables.append(QJsonObject{{"family", header->nfgen_family},
                                  {"name", name},
                                  {"owner", owner.startsWith("Netraxis/") ? owner : QString()}});
    }
    result.profiles = {
        {"backend", "nftables"}, {"tables", tables}, {"chains", snapshot.value().chains.size()}};
    for (const auto &message : snapshot.value().rules) {
        auto header = nativeValue<nfgenmsg>(message.payload);
        if (!header)
            return Result<Observation<FirewallInventory>>::failure(
                linuxError(EBADMSG, "nftables rule header"));
        auto attrs = netlinkAttributes(message.payload.mid(NLMSG_ALIGN(sizeof(nfgenmsg))));
        if (!attrs)
            return Result<Observation<FirewallInventory>>::failure(attrs.error());
        FirewallRecord rule;
        auto table = text(attrs.value(), NFTA_RULE_TABLE), chain = text(attrs.value(), NFTA_RULE_CHAIN);
        auto rawHandle = nativeValue<quint64>(netlinkAttributeValue(attrs.value(), NFTA_RULE_HANDLE));
        quint64 handle = rawHandle ? qFromBigEndian(*rawHandle) : 0;
        rule.nativeId =
            QString::number(header->nfgen_family) + "/" + table + "/" + chain + "/" + QString::number(handle);
        rule.name = table + "/" + chain + " #" + QString::number(handle);
        rule.ownerTag = owners.value(QString::number(header->nfgen_family) + "/" + table);
        if (!rule.ownerTag.startsWith("Netraxis/"))
            rule.ownerTag.clear();
        rule.direction = chain == "input" ? "inbound" : chain == "output" ? "outbound" : "native chain";
        rule.enabled = true;
        QJsonArray expressions;
        auto nested = netlinkAttributes(netlinkAttributeValue(attrs.value(), NFTA_RULE_EXPRESSIONS));
        if (!nested)
            return Result<Observation<FirewallInventory>>::failure(nested.error());
        for (const auto &expression : nested.value()) {
            auto body = netlinkAttributes(expression.value);
            if (!body)
                return Result<Observation<FirewallInventory>>::failure(body.error());
            auto name = text(body.value(), NFTA_EXPR_NAME);
            auto data = netlinkAttributeValue(body.value(), NFTA_EXPR_DATA);
            expressions.append(
                QJsonObject{{"type", name}, {"native_data", QString::fromLatin1(data.toHex())}});
            if (name == "immediate") {
                auto values = netlinkAttributes(data);
                if (values) {
                    auto immediate =
                        netlinkAttributes(netlinkAttributeValue(values.value(), NFTA_IMMEDIATE_DATA));
                    if (immediate) {
                        auto verdict =
                            netlinkAttributes(netlinkAttributeValue(immediate.value(), NFTA_DATA_VERDICT));
                        if (verdict) {
                            auto code = nativeValue<quint32>(
                                netlinkAttributeValue(verdict.value(), NFTA_VERDICT_CODE));
                            if (code)
                                rule.action = ntohl(*code) == NF_ACCEPT ? "allow"
                                              : ntohl(*code) == NF_DROP ? "deny"
                                                                        : "native verdict";
                        }
                    }
                }
            }
        }
        rule.native = {{"table", table},
                       {"chain", chain},
                       {"family", header->nfgen_family},
                       {"handle", QString::number(handle)},
                       {"expressions", expressions}};
        result.rules.push_back(rule);
    }
    return Result<Observation<FirewallInventory>>::success(
        nativeObservation(result, platform, "firewall", "Linux.netfilter.nftables"));
}
Result<Observation<FirewallInventory>> LinuxPlatform::firewall(const TaskContext &context) {
    return linuxFirewallInventory(descriptor(), context);
}
} // namespace netraxis
