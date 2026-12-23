#include "OpenWrtData.h"
#include "domain/DhcpModels.h"
#include <QJsonArray>
#include <QRegularExpression>
namespace netraxis {
namespace {
Error malformed() {
    return {ErrorCode::CorruptData, "The OpenWrt data does not match the supported API contract.", false,
            "openwrt_data"};
}
const QMap<QString, QStringList> publicOptions{
    {"network/interface",
     {"proto", "device", "ifname", "ipaddr", "netmask", "gateway", "dns", "peerdns", "ip6assign", "metric",
      "disabled"}},
    {"network/route", {"interface", "target", "netmask", "gateway", "metric", "table", "disabled"}},
    {"network/route6", {"interface", "target", "gateway", "metric", "table", "disabled"}},
    {"dhcp/dhcp",
     {"interface", "start", "limit", "leasetime", "ignore", "dynamicdhcp", "dhcpv6", "ra", "ra_management"}},
    {"dhcp/host", {"name", "mac", "ip", "duid", "hostid", "leasetime", "dns", "instance"}},
    {"dhcp/dnsmasq",
     {"server", "noresolv", "resolvfile", "local", "domain", "port", "localuse", "cachesize"}},
    {"firewall/zone", {"name", "network", "input", "output", "forward", "masq", "mtu_fix", "family"}},
    {"firewall/redirect",
     {"name", "src", "src_dport", "src_ip", "src_dip", "dest", "dest_ip", "dest_port", "proto", "target",
      "enabled", "family", "reflection"}},
    {"firewall/rule",
     {"name", "src", "src_ip", "src_port", "dest", "dest_ip", "dest_port", "proto", "target", "enabled",
      "family"}},
    {"wireless/wifi-device",
     {"type", "path", "channel", "htmode", "country", "disabled", "band", "txpower", "hwmode"}},
    {"wireless/wifi-iface",
     {"device", "network", "mode", "ssid", "encryption", "disabled", "isolate", "hidden"}}};
bool scalar(const QJsonValue &value) {
    if (value.isString())
        return value.toString().size() <= 1024 && !value.toString().contains(QChar::Null);
    if (value.isDouble() || value.isBool())
        return true;
    if (value.isArray()) {
        if (value.toArray().size() > 256)
            return false;
        for (const auto &item : value.toArray())
            if (!item.isString() || item.toString().size() > 1024 || item.toString().contains(QChar::Null))
                return false;
        return true;
    }
    return false;
}
QJsonValue runtime(const QJsonValue &value, int depth, int &count) {
    static const QSet<QString> keys{"interface",    "up",          "pending",
                                    "available",    "autostart",   "dynamic",
                                    "uptime",       "proto",       "device",
                                    "l3_device",    "metric",      "ipv4-address",
                                    "ipv6-address", "ipv6-prefix", "ipv6-prefix-assignment",
                                    "route",        "dns-server",  "dns-search",
                                    "address",      "mask",        "target",
                                    "nexthop",      "source",      "table",
                                    "valid",        "preferred",   "local-address",
                                    "name",         "macaddr",     "mtu",
                                    "mtu6",         "speed",       "carrier",
                                    "statistics",   "rx_bytes",    "tx_bytes",
                                    "rx_packets",   "tx_packets",  "rx_errors",
                                    "tx_errors",    "rx_dropped",  "tx_dropped",
                                    "localtime",    "memory",      "load",
                                    "swap",         "total",       "free",
                                    "shared",       "buffered",    "cached",
                                    "hostname"};
    if (depth > 12 || ++count > 20000)
        return QJsonValue(QJsonValue::Undefined);
    if (value.isObject()) {
        QJsonObject out;
        auto obj = value.toObject();
        for (auto it = obj.begin(); it != obj.end(); ++it)
            if (keys.contains(it.key())) {
                auto safe = runtime(it.value(), depth + 1, count);
                if (safe.isUndefined())
                    return safe;
                out.insert(it.key(), safe);
            }
        return out;
    }
    if (value.isArray()) {
        QJsonArray out;
        if (value.toArray().size() > 2048)
            return QJsonValue(QJsonValue::Undefined);
        for (const auto &item : value.toArray()) {
            auto safe = runtime(item, depth + 1, count);
            if (safe.isUndefined())
                return safe;
            out << safe;
        }
        return out;
    }
    return scalar(value) || value.isNull() ? value : QJsonValue(QJsonValue::Undefined);
}
} // namespace
Evidence openWrtEvidence(const RouterCall &call, const QString &method, Availability availability) {
    return {QUuid::createUuid(),
            call.profile.id,
            EvidenceKind::DeviceReported,
            "OpenWrt.ubus." + method,
            "Configured OpenWrt RPC endpoint",
            QDateTime::currentDateTimeUtc(),
            {},
            30000,
            availability,
            {}};
}
Result<RouterIdentity> normalizeOpenWrtIdentity(const RouterCall &call, const QJsonObject &board) {
    auto release = board.value("release").toObject();
    if (release.value("distribution").toString() != "OpenWrt" || !release.value("version").isString())
        return Result<RouterIdentity>::failure(
            {ErrorCode::Unsupported, "The RPC endpoint did not report an OpenWrt firmware identity.", false,
             "openwrt_identity"});
    RouterIdentity value;
    value.model = board.value("model").toString();
    value.operatingSystem = "OpenWrt";
    value.firmware = release.value("version").toString();
    value.operatingSystemVersion = QVersionNumber::fromString(value.firmware);
    value.protocol = call.profile.endpoint.scheme();
    value.stableDeviceId = board.value("serial").toString();
    value.evidence = openWrtEvidence(call, "system.board");
    auto valid = value.validate(call.profile.id);
    return valid ? Result<RouterIdentity>::success(value) : Result<RouterIdentity>::failure(valid.error());
}
bool supportedOpenWrtWrites(const RouterIdentity &identity) {
    static const QRegularExpression release("^(22\\.03|23\\.05|24\\.10)\\.[0-9]+$");
    return identity.operatingSystem == "OpenWrt" && release.match(identity.firmware).hasMatch();
}
Result<QJsonObject> publicOpenWrtConfig(const QString &config, const QJsonObject &values,
                                        const QStringList &types) {
    if (!QStringList{"network", "dhcp", "firewall", "wireless"}.contains(config) || values.size() > 1024)
        return Result<QJsonObject>::failure(malformed());
    QJsonArray sections;
    int omitted = 0;
    for (auto it = values.begin(); it != values.end(); ++it) {
        if (it.key().size() > 128 || !it.value().isObject())
            return Result<QJsonObject>::failure(malformed());
        auto original = it.value().toObject();
        auto type = original.value(".type").toString();
        auto allowed = publicOptions.value(config + "/" + type);
        if (allowed.isEmpty() || (!types.isEmpty() && !types.contains(type))) {
            ++omitted;
            continue;
        }
        QJsonObject options;
        for (const auto &name : allowed)
            if (original.contains(name)) {
                auto option = original.value(name);
                if (!scalar(option))
                    return Result<QJsonObject>::failure(malformed());
                options.insert(name, option);
            }
        sections << QJsonObject{{"section", it.key()}, {"type", type}, {"options", options}};
    }
    return Result<QJsonObject>::success(
        {{"configuration", config},
         {"sections", sections},
         {"omitted_sections", omitted},
         {"view", "Persistent UCI configuration; secret options are excluded. Runtime state is separate."}});
}
Result<QJsonObject> publicOpenWrtRuntime(const QJsonObject &object) {
    int count = 0;
    auto safe = runtime(object, 0, count);
    if (!safe.isObject() || count > 20000)
        return Result<QJsonObject>::failure(malformed());
    return Result<QJsonObject>::success(safe.toObject());
}
Result<QJsonObject> normalizeOpenWrtLeases(const RouterCall &call, const QJsonObject &data) {
    QJsonArray leases;
    int omitted = 0;
    bool present = false;
    for (const auto &family : {QString("dhcp_leases"), QString("dhcp6_leases")}) {
        if (!data.contains(family))
            continue;
        present = true;
        if (!data.value(family).isArray() || data.value(family).toArray().size() > 2048)
            return Result<QJsonObject>::failure(malformed());
        for (const auto &entry : data.value(family).toArray()) {
            if (!entry.isObject())
                return Result<QJsonObject>::failure(malformed());
            auto object = entry.toObject();
            auto ip =
                IpAddress::parse(object.value(family == "dhcp_leases" ? "ipaddr" : "ip6addr").toString());
            if (!ip) {
                ++omitted;
                continue;
            }
            QByteArray mac;
            auto text = object.value("macaddr").toString();
            if (!text.isEmpty()) {
                text.remove(':');
                mac = QByteArray::fromHex(text.toLatin1());
                if (QString::fromLatin1(mac.toHex()).compare(text, Qt::CaseInsensitive)) {
                    ++omitted;
                    continue;
                }
            }
            ReportedDhcpLease lease{call.profile.id,
                                    call.workspace.workspaceId,
                                    mac,
                                    ip.value(),
                                    object.value("hostname").toString(),
                                    {},
                                    {},
                                    openWrtEvidence(call, "luci-rpc.getDHCPLeases")};
            if (object.contains("expires")) {
                auto value = object.value("expires");
                if (!value.isDouble() || value.toDouble() < 0 || value.toDouble() > 0xffffffffULL ||
                    value.toDouble() != double(quint64(value.toDouble())))
                    return Result<QJsonObject>::failure(malformed());
                if (value.toDouble() > 0)
                    lease.expiresAt = lease.evidence.observedAt.addSecs(qint64(value.toDouble()));
            }
            if (!lease.validate()) {
                ++omitted;
                continue;
            }
            auto normalized = lease.toJson();
            normalized.insert("lease_expiry", lease.expiresAt.isValid()
                                                  ? "Reported remaining lifetime"
                                                  : "Unreported or unlimited; no timestamp fabricated");
            leases << normalized;
        }
    }
    if (!present)
        return Result<QJsonObject>::failure(malformed());
    return Result<QJsonObject>::success({{"leases", leases},
                                         {"omitted_unsupported_entries", omitted},
                                         {"view", "Router-reported DHCP leases; neither configured "
                                                  "reservations nor proof that clients are online."}});
}
} // namespace netraxis
