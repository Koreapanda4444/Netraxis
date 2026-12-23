#include "OpenWrtChanges.h"
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonArray>
namespace netraxis {
QByteArray openWrtConfigDigest(const QJsonObject &config) {
    return QCryptographicHash::hash(QJsonDocument(config).toJson(QJsonDocument::Compact),
                                    QCryptographicHash::Sha256)
        .toHex();
}
QByteArray openWrtRecoveryScope(const RouterCall &call) {
    return QCryptographicHash::hash(capabilityCacheKey(call).profileRevision +
                                        call.workspace.environmentSignature +
                                        call.approvedPeerCertificateSha256,
                                    QCryptographicHash::Sha256)
        .toHex();
}
QByteArray openWrtTarget(const RouterCall &call) {
    return capabilityCacheKey(call).text().toUtf8() + "/" + QByteArray::number(call.workspace.generation) +
           "/" + (call.session ? call.session->id.toByteArray() : QByteArray{}) + "/" +
           call.approvedPeerCertificateSha256;
}
bool openWrtMutationAllowed(const RouterCall &call, const QString &config, const OpenWrtMethods &methods) {
    if (!call.session || !openWrtAllows(*call.session, "uci", config, "read") ||
        !openWrtAllows(*call.session, "uci", config, "write"))
        return false;
    for (const auto &method :
         {"get", "set", "add", "delete", "changes", "apply", "confirm", "rollback", "revert"})
        if (!methods.value("uci").contains(method) || !openWrtAllows(*call.session, "ubus", "uci", method))
            return false;
    static const QMap<QString, QMap<QString, QString>> requiredArguments{
        {"get", {{"config", "string"}}},
        {"set", {{"config", "string"}, {"section", "string"}, {"values", "object"}}},
        {"add", {{"config", "string"}, {"type", "string"}, {"name", "string"}, {"values", "object"}}},
        {"delete", {{"config", "string"}, {"section", "string"}}},
        {"changes", {{"ubus_rpc_session", "string"}}},
        {"apply", {{"rollback", "boolean"}, {"timeout", "number"}, {"ubus_rpc_session", "string"}}},
        {"confirm", {{"ubus_rpc_session", "string"}}},
        {"rollback", {{"ubus_rpc_session", "string"}}},
        {"revert", {{"config", "string"}}}};
    const auto uciMethods = methods.value("uci");
    for (auto method = requiredArguments.begin(); method != requiredArguments.end(); ++method) {
        const auto reported = uciMethods.value(method.key());
        for (auto argument = method.value().begin(); argument != method.value().end(); ++argument)
            if (reported.value(argument.key()).toString() != argument.value())
                return false;
    }
    if (config == "wireless" && (!methods.value("network.wireless").contains("status") ||
                                 !openWrtAllows(*call.session, "ubus", "network.wireless", "status")))
        return false;
    return true;
}
namespace {
RouterSettingField text(const QString &id, const QString &label, RouterFieldType type = RouterFieldType::Text,
                        bool required = false) {
    RouterSettingField f;
    f.id = id;
    f.label = label;
    f.type = type;
    f.required = required;
    return f;
}
RouterSettingField choice(const QString &id, const QString &label, const QStringList &choices,
                          bool required = true) {
    auto f = text(id, label, RouterFieldType::Choice, required);
    f.choices = choices;
    return f;
}
RouterSettingField flag(const QString &id, const QString &label) {
    return text(id, label, RouterFieldType::Boolean, false);
}
RouterSettingField port(const QString &id, const QString &label) {
    auto f = text(id, label, RouterFieldType::Port, true);
    f.minimum = 1;
    f.maximum = 65535;
    f.defaultValue = 8080;
    return f;
}
QStringList sections(const QJsonObject &config, const QString &type) {
    QStringList ids;
    for (auto it = config.begin(); it != config.end() && ids.size() < 256; ++it)
        if (it.value().toObject().value(".type") == type)
            ids << it.key();
    return ids;
}
} // namespace
QVector<RouterSettingSchema> openWrtSchemas(const RouterCall &call, const RouterIdentity &identity,
                                            const OpenWrtMethods &methods,
                                            const QMap<QString, QJsonObject> &configs) {
    QVector<RouterSettingSchema> result;
    if (!supportedOpenWrtWrites(identity))
        return result;
    auto add = [&](const QString &resource, const QString &title, RouterCapabilityKind capability,
                   const QString &config, const QVector<RouterSettingField> &fields) {
        if (!configs.contains(config) || !openWrtMutationAllowed(call, config, methods))
            return;
        RouterSettingSchema schema;
        schema.id = "openwrt." + resource;
        schema.adapterId = "openwrt";
        schema.revision = "uci-v1/" + identity.firmware;
        schema.title = title;
        schema.capability = capability;
        schema.description = "Review the before and after values before applying. The router keeps a "
                             "90-second rollback window; only verified readback is confirmed. Unknown "
                             "firmware, missing APIs and ACL denials disable changes.";
        schema.firmwareVersions = {identity.firmware};
        schema.fields = fields;
        if (resource == "reservation" || resource == "port-forward" || resource == "firewall-rule") {
            QStringList required =
                resource == "reservation" ? QStringList{"mac", "ip"}
                : resource == "port-forward"
                    ? QStringList{"src", "dest", "proto", "external_port", "ip", "internal_port"}
                    : QStringList{"src", "dest", "proto", "port", "target"};
            for (auto &field : schema.fields)
                if (field.id != "action")
                    field.required = false;
            for (const auto &name : required)
                for (const auto &action : {QString("create"), QString("update")})
                    schema.constraints.push_back(
                        {RouterConstraintKind::RequiredWhen, "action", name, action});
            for (const auto &action : {QString("update"), QString("delete")})
                schema.constraints.push_back(
                    {RouterConstraintKind::RequiredWhen, "action", "section", action});
        }
        if (schema.validate())
            result << schema;
    };
    auto action = choice("action", "Operation", {"create", "update", "delete"});
    action.defaultValue = "create";
    auto section = text("section", "Owned section ID for update/delete");
    section.description = "Only sections created and verified by this application in the same router context "
                          "can be changed. Existing unrelated sections remain read only.";
    add("reservation", "DHCP reservation", RouterCapabilityKind::DhcpReservations, "dhcp",
        {action, section, text("name", "Hostname"),
         text("mac", "Unicast MAC address", RouterFieldType::HardwareAddress),
         text("ip", "Reserved IPv4 address", RouterFieldType::IpAddress)});
    const auto interfaces = sections(configs.value("network"), "interface");
    if (!interfaces.isEmpty())
        add("dns", "Interface DNS override", RouterCapabilityKind::Dns, "network",
            {choice("section", "Reported interface", interfaces),
             text("servers", "DNS server IP addresses, separated by commas", RouterFieldType::Text, true)});
    QStringList zones;
    const auto firewall = configs.value("firewall");
    for (auto it = firewall.begin(); it != firewall.end() && zones.size() < 256; ++it) {
        auto value = it.value().toObject();
        if (value.value(".type") == "zone" && value.value("name").isString() &&
            !value.value("name").toString().isEmpty() && !zones.contains(value.value("name").toString()))
            zones << value.value("name").toString();
    }
    if (!zones.isEmpty()) {
        add("port-forward", "Port forward (owned sections)", RouterCapabilityKind::PortMappings, "firewall",
            {action, section, text("name", "Rule name"), choice("src", "Reported source zone", zones),
             choice("dest", "Reported destination zone", zones), choice("proto", "Transport", {"tcp", "udp"}),
             port("external_port", "External port"),
             text("ip", "Destination IPv4 address", RouterFieldType::IpAddress, true),
             port("internal_port", "Destination port")});
        add("firewall-rule", "Firewall rule (owned sections)", RouterCapabilityKind::Firewall, "firewall",
            {action, section, text("name", "Rule name"), choice("src", "Reported source zone", zones),
             choice("dest", "Reported destination zone", zones), choice("proto", "Transport", {"tcp", "udp"}),
             port("port", "Destination port"), choice("target", "Action", {"ACCEPT", "REJECT", "DROP"}),
             text("source_prefix", "Optional IPv4 source prefix", RouterFieldType::Subnet)});
    }
    auto radios = sections(configs.value("wireless"), "wifi-device"),
         ssids = sections(configs.value("wireless"), "wifi-iface");
    if (!radios.isEmpty()) {
        auto disabled = flag("disabled", "Disable this radio");
        disabled.required = true;
        disabled.defaultValue = false;
        add("wifi-radio", "Wireless radio enabled state", RouterCapabilityKind::WiFi, "wireless",
            {choice("section", "Reported radio", radios), disabled});
    }
    if (!ssids.isEmpty()) {
        auto ssid = text("ssid", "SSID (1–32 UTF-8 bytes)");
        ssid.maximumLength = 32;
        QVector<RouterSettingField> fields{choice("section", "Reported wireless interface", ssids), ssid,
                                           flag("isolate", "Client isolation"), flag("hidden", "Hide SSID")};
        if (!interfaces.isEmpty())
            fields << choice("guest_network", "Existing isolated guest network", interfaces, false);
        add("wifi-ssid", "Wireless SSID and existing guest binding", RouterCapabilityKind::WiFi, "wireless",
            fields);
    }
    return result;
}
} // namespace netraxis
