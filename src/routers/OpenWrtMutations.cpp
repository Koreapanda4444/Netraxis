#include "OpenWrtAdapter.h"
#include <QJsonArray>
#include <QRegularExpression>
namespace netraxis {
namespace {
Error denied(const QString &reason) { return {ErrorCode::Unsupported, reason, false, "openwrt_change"}; }
Error conflict(const QString &reason) { return {ErrorCode::Conflict, reason, false, "openwrt_change"}; }
Error uncertain() {
    return {ErrorCode::Conflict,
            "The change is unconfirmed. No write will be repeated automatically. If apply reached the "
            "router, its 90-second rollback window remains responsible for recovery; verify the router "
            "before another change.",
            false, "openwrt_uncertain"};
}
QString flag(const QJsonValue &value) {
    return value.isBool()     ? (value.toBool() ? "1" : "0")
           : value.isDouble() ? QString::number(value.toInt())
                              : value.toString();
}
QStringList strings(const QJsonValue &value) {
    QStringList out;
    if (value.isString())
        out = value.toString().split(' ', Qt::SkipEmptyParts);
    else if (value.isArray())
        for (const auto &entry : value.toArray())
            if (entry.isString())
                out << entry.toString();
    out.sort();
    return out;
}
bool optionEqual(const QJsonValue &actual, const QJsonValue &expected) {
    return expected.isArray() ? strings(actual) == strings(expected) : flag(actual) == flag(expected);
}
bool lanHost(const QString &text, const RouterCall &call, const QJsonObject &network) {
    auto ip = IpAddress::parse(text);
    auto subnet = call.permit.scope().subnet;
    if (!ip || !subnet || !ip.value().isV4() || subnet->prefix() < 1 || subnet->prefix() > 30 ||
        !subnet->contains(ip.value()) || ip.value() == subnet->network() ||
        ip.value().native().isLoopback() || ip.value().native().isMulticast())
        return false;
    quint32 hostMask = 0xffffffffu >> subnet->prefix();
    if ((ip.value().native().toIPv4Address() & hostMask) == hostMask)
        return false;
    for (auto it = network.begin(); it != network.end(); ++it) {
        auto raw = it.value().toObject();
        for (const auto &address : strings(raw.value("ipaddr")))
            if (address.section('/', 0, 0) == ip.value().text())
                return false;
    }
    return true;
}
bool uniqueZone(const QJsonObject &firewall, const QString &name) {
    int count = 0;
    for (auto it = firewall.begin(); it != firewall.end(); ++it) {
        auto v = it.value().toObject();
        if (v.value(".type") == "zone" && v.value("name") == name)
            ++count;
    }
    return count == 1;
}
Result<QJsonObject> publicSection(const QString &config, const QString &section, const QJsonObject &raw) {
    auto safe = publicOpenWrtConfig(config, QJsonObject{{section, raw}});
    if (!safe)
        return safe;
    auto sections = safe.value().value("sections").toArray();
    if (sections.size() != 1)
        return Result<QJsonObject>::failure(denied("This section type has no supported public contract."));
    return Result<QJsonObject>::success(sections.first().toObject());
}
bool wirelessMatches(const QJsonObject &status, const OpenWrtChangePlan &plan) {
    if (plan.resource == "wifi-radio") {
        auto radio = status.value(plan.section).toObject();
        return radio.contains("disabled") &&
               optionEqual(radio.value("disabled"), plan.after.value("disabled"));
    }
    for (auto it = status.begin(); it != status.end(); ++it)
        for (const auto &entry : it.value().toObject().value("interfaces").toArray()) {
            auto iface = entry.toObject();
            if (iface.value("section") != plan.section)
                continue;
            auto config = iface.value("config").toObject();
            for (auto option = plan.after.begin(); option != plan.after.end(); ++option)
                if (!config.contains(option.key()) ||
                    !optionEqual(config.value(option.key()), option.value()))
                    return false;
            return true;
        }
    return false;
}
} // namespace
QString OpenWrtAdapter::ownershipKey(const RouterCall &call, const QString &config,
                                     const QString &section) const {
    return QString::fromLatin1(capabilityCacheKey(call).profileRevision) + "/" +
           QString::fromLatin1(call.workspace.environmentSignature) + "/" +
           QString::fromLatin1(call.approvedPeerCertificateSha256) + "/" + config + "/" + section;
}
Result<QMap<QString, QJsonObject>> OpenWrtAdapter::mutationConfigs(const RouterCall &call,
                                                                   const TaskContext &task) {
    QMap<QString, QJsonObject> values;
    for (const auto &name : {QString("network"), QString("dhcp"), QString("firewall"), QString("wireless")}) {
        auto value = config(call, name, task);
        if (value) {
            auto safe = publicOpenWrtConfig(name, value.value());
            if (!safe)
                return Result<QMap<QString, QJsonObject>>::failure(safe.error());
            values.insert(name, value.value());
        } else if (value.error().code != ErrorCode::Unsupported &&
                   value.error().code != ErrorCode::PermissionDenied)
            return Result<QMap<QString, QJsonObject>>::failure(value.error());
    }
    return Result<QMap<QString, QJsonObject>>::success(values);
}
Result<OpenWrtChangePlan> OpenWrtAdapter::preview(const RouterCall &call, const QString &schemaId,
                                                  const QJsonObject &input, const TaskContext &task) {
    auto board = identity(call, task);
    if (!board)
        return Result<OpenWrtChangePlan>::failure(board.error());
    if (!supportedOpenWrtWrites(board.value()))
        return Result<OpenWrtChangePlan>::failure(
            denied("Writes are limited to observed API contracts on stable OpenWrt 22.03.x, 23.05.x and "
                   "24.10.x. Unknown releases and snapshots remain read only."));
    auto methods = rpc_.methods(call, task);
    if (!methods)
        return Result<OpenWrtChangePlan>::failure(methods.error());
    auto configs = mutationConfigs(call, task);
    if (!configs)
        return Result<OpenWrtChangePlan>::failure(configs.error());
    auto schemas = openWrtSchemas(call, board.value(), methods.value(), configs.value());
    std::optional<RouterSettingSchema> schema;
    for (const auto &candidate : schemas)
        if (candidate.id == schemaId)
            schema = candidate;
    if (!schema)
        return Result<OpenWrtChangePlan>::failure(
            denied("This schema is unavailable for the current firmware, installed APIs or ACL."));
    auto validated = validateRouterSettings(*schema, input);
    if (!validated)
        return Result<OpenWrtChangePlan>::failure(validated.error());
    const auto values = validated.value();
    auto resource = schemaId.mid(8);
    OpenWrtChangePlan plan;
    plan.id = QUuid::createUuid();
    plan.routerId = call.profile.id;
    plan.resource = resource;
    plan.firmware = board.value().firmware;
    plan.values = values;
    plan.action = values.value("action").toString("update");
    plan.section = values.value("section").toString();
    plan.createdAt = QDateTime::currentDateTimeUtc();
    plan.expiresAt = plan.createdAt.addSecs(120);
    plan.expiry = QDeadlineTimer(120000);
    plan.target = openWrtTarget(call);
    if (resource == "reservation") {
        plan.config = "dhcp";
        plan.type = "host";
    } else if (resource == "dns") {
        plan.config = "network";
        plan.type = "interface";
    } else if (resource == "port-forward") {
        plan.config = "firewall";
        plan.type = "redirect";
    } else if (resource == "firewall-rule") {
        plan.config = "firewall";
        plan.type = "rule";
    } else if (resource == "wifi-radio" || resource == "wifi-ssid") {
        plan.config = "wireless";
        plan.type = resource == "wifi-radio" ? "wifi-device" : "wifi-iface";
    } else
        return Result<OpenWrtChangePlan>::failure(denied("Unsupported change resource."));
    const auto raw = configs.value().value(plan.config);
    plan.configDigest = openWrtConfigDigest(raw);
    const bool owned = resource == "reservation" || resource == "port-forward" || resource == "firewall-rule";
    if (owned && plan.action == "create") {
        if (plan.section.isEmpty())
            plan.section = "netraxis_" + QUuid::createUuid().toString(QUuid::WithoutBraces).remove('-');
        static const QRegularExpression ownedName("^netraxis_[a-f0-9]{32}$");
        if (!ownedName.match(plan.section).hasMatch())
            return Result<OpenWrtChangePlan>::failure(
                denied("A new owned section must use a reserved Netraxis UUID name."));
        if (raw.contains(plan.section))
            return Result<OpenWrtChangePlan>::failure(conflict("The new section ID already exists."));
    } else {
        if (!raw.contains(plan.section) || raw.value(plan.section).toObject().value(".type") != plan.type)
            return Result<OpenWrtChangePlan>::failure(
                conflict("The selected section no longer matches its expected type."));
        if (owned && (!ownedSections_.contains(ownershipKey(call, plan.config, plan.section)) ||
                      ownedSections_.value(ownershipKey(call, plan.config, plan.section)) !=
                          openWrtConfigDigest(raw.value(plan.section).toObject())))
            return Result<OpenWrtChangePlan>::failure(
                denied("Existing sections are read only unless this application created and verified them in "
                       "the current router context."));
        auto before = publicSection(plan.config, plan.section, raw.value(plan.section).toObject());
        if (!before)
            return Result<OpenWrtChangePlan>::failure(before.error());
        plan.before = before.value();
    }
    if (plan.action != "delete") {
        if (resource == "reservation") {
            auto mac = values.value("mac").toString(), ip = values.value("ip").toString();
            if (mac.isEmpty() || !lanHost(ip, call, configs.value().value("network")))
                return Result<OpenWrtChangePlan>::failure(
                    denied("Create/update requires a unicast MAC and a host IPv4 address inside the "
                           "authorized LAN, excluding router and subnet addresses."));
            for (auto it = raw.begin(); it != raw.end(); ++it) {
                if (it.key() == plan.section)
                    continue;
                auto host = it.value().toObject();
                if (host.value(".type") != "host")
                    continue;
                auto reported = host.value("mac").toString().toLower();
                if (host.value("ip") == ip || reported == mac.toLower())
                    return Result<OpenWrtChangePlan>::failure(
                        conflict("An existing reservation already uses this IP address or MAC."));
            }
            const auto hostname = values.value("name").toString();
            if (!hostname.isEmpty()) {
                static const QRegularExpression label("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$");
                for (const auto &part : hostname.split('.'))
                    if (!label.match(part).hasMatch())
                        return Result<OpenWrtChangePlan>::failure(denied(
                            "Use DNS hostname labels of 1–63 ASCII letters, digits or interior hyphens."));
            }
            plan.after = {{"mac", mac}, {"ip", ip}};
            if (values.contains("name"))
                plan.after.insert("name", values.value("name"));
        } else if (resource == "dns") {
            const auto servers = values.value("servers").toString().split(',', Qt::SkipEmptyParts);
            if (servers.isEmpty() || servers.size() > 8)
                return Result<OpenWrtChangePlan>::failure(denied("Supply 1–8 numeric DNS server addresses."));
            QJsonArray addresses;
            for (const auto &server : servers) {
                auto ip = IpAddress::parse(server.trimmed());
                if (!ip || ip.value().native().isNull() || ip.value().native().isMulticast())
                    return Result<OpenWrtChangePlan>::failure(
                        denied("A DNS server is not a usable numeric address."));
                if (!addresses.contains(ip.value().text()))
                    addresses << ip.value().text();
            }
            plan.after = {{"dns", addresses}, {"peerdns", "0"}};
        } else if (resource == "port-forward" || resource == "firewall-rule") {
            auto src = values.value("src").toString(), dest = values.value("dest").toString();
            const auto firewall = configs.value().value("firewall");
            if (src == dest || !uniqueZone(firewall, src) || !uniqueZone(firewall, dest))
                return Result<OpenWrtChangePlan>::failure(denied(
                    "Select distinct, unambiguous source and destination zones reported by this router."));
            plan.after = {{"name", values.value("name").toString("Netraxis")},
                          {"src", src},
                          {"dest", dest},
                          {"proto", values.value("proto")},
                          {"enabled", "1"},
                          {"family", "ipv4"}};
            if (resource == "port-forward") {
                auto ip = values.value("ip").toString();
                if (!lanHost(ip, call, configs.value().value("network")))
                    return Result<OpenWrtChangePlan>::failure(
                        denied("The forwarding destination must be a host in the authorized LAN."));
                plan.after.insert("src_dport", QString::number(values.value("external_port").toInt()));
                plan.after.insert("dest_ip", ip);
                plan.after.insert("dest_port", QString::number(values.value("internal_port").toInt()));
                plan.after.insert("target", "DNAT");
            } else {
                plan.after.insert("dest_port", QString::number(values.value("port").toInt()));
                plan.after.insert("target", values.value("target"));
                if (values.contains("source_prefix")) {
                    auto prefix = IpSubnet::parse(values.value("source_prefix").toString());
                    if (!prefix || !prefix.value().network().isV4())
                        return Result<OpenWrtChangePlan>::failure(
                            denied("Only IPv4 source prefixes are supported by this rule subset."));
                    plan.after.insert("src_ip", prefix.value().text());
                }
            }
        } else {
            if (resource == "wifi-radio")
                plan.after.insert("disabled", values.value("disabled").toBool() ? "1" : "0");
            else {
                if (raw.value(plan.section).toObject().value("mode") != "ap")
                    return Result<OpenWrtChangePlan>::failure(
                        denied("SSID editing is limited to existing AP interfaces; station uplinks are "
                               "unsupported."));
                if (values.contains("ssid")) {
                    auto ssid = values.value("ssid").toString();
                    if (ssid.toUtf8().isEmpty() || ssid.toUtf8().size() > 32)
                        return Result<OpenWrtChangePlan>::failure(
                            denied("SSID must contain 1–32 UTF-8 bytes."));
                    plan.after.insert("ssid", ssid);
                }
                for (const auto &option : {"isolate", "hidden"})
                    if (values.contains(option))
                        plan.after.insert(option, values.value(option).toBool() ? "1" : "0");
                if (values.contains("guest_network")) {
                    auto guest = values.value("guest_network").toString();
                    auto network = configs.value().value("network").value(guest).toObject();
                    if (network.value(".type") != "interface" || network.value("proto") != "static" ||
                        network.value("ipaddr").toString() == call.profile.endpoint.host())
                        return Result<OpenWrtChangePlan>::failure(denied(
                            "Choose an existing static guest network distinct from the management network."));
                    bool isolated = false;
                    QString zone;
                    auto firewall = configs.value().value("firewall");
                    for (auto it = firewall.begin(); it != firewall.end(); ++it) {
                        auto entry = it.value().toObject();
                        if (entry.value(".type") == "zone" &&
                            strings(entry.value("network")).contains(guest)) {
                            if (isolated)
                                return Result<OpenWrtChangePlan>::failure(
                                    denied("The guest network belongs to multiple zones."));
                            isolated =
                                QStringList{"REJECT", "DROP"}.contains(entry.value("input").toString()) &&
                                QStringList{"REJECT", "DROP"}.contains(entry.value("forward").toString());
                            zone = entry.value("name").toString();
                        }
                    }
                    if (!isolated)
                        return Result<OpenWrtChangePlan>::failure(denied(
                            "The existing guest zone must report rejecting input and forwarding policies."));
                    for (auto it = firewall.begin(); it != firewall.end(); ++it) {
                        auto entry = it.value().toObject();
                        if (entry.value("src") == zone &&
                            (entry.value(".type") == "forwarding" ||
                             (entry.value(".type") == "rule" && entry.value("target") == "ACCEPT" &&
                              !entry.value("dest").toString().isEmpty())))
                            return Result<OpenWrtChangePlan>::failure(
                                denied("This limited guest binding does not accept explicit forwarding from "
                                       "the guest zone."));
                    }
                    plan.after.insert("network", QJsonArray{guest});
                    plan.after.insert("isolate", "1");
                }
            }
            if (plan.after.isEmpty())
                return Result<OpenWrtChangePlan>::failure(
                    denied("Choose at least one supported wireless setting."));
            auto status = rpc_.call(call, "network.wireless", "status", {}, task);
            if (!status)
                return Result<OpenWrtChangePlan>::failure(status.error());
            for (auto option = plan.after.begin(); option != plan.after.end(); ++option) {
                bool found = false;
                if (resource == "wifi-radio")
                    found = status.value().value(plan.section).toObject().contains(option.key());
                else
                    for (auto radio = status.value().begin(); radio != status.value().end(); ++radio)
                        for (const auto &entry : radio.value().toObject().value("interfaces").toArray())
                            if (entry.toObject().value("section") == plan.section &&
                                entry.toObject().value("config").toObject().contains(option.key()))
                                found = true;
                if (!found)
                    return Result<OpenWrtChangePlan>::failure(denied(
                        "The installed wireless runtime API cannot verify one of the selected options."));
            }
        }
    }
    if (plan.action == "update") {
        const auto existing = raw.value(plan.section).toObject();
        bool differs = false;
        for (auto it = plan.after.begin(); it != plan.after.end(); ++it)
            if (!existing.contains(it.key()) || !optionEqual(existing.value(it.key()), it.value()))
                differs = true;
        if (!differs)
            return Result<OpenWrtChangePlan>::failure(
                conflict("The selected patch does not change the current configuration."));
    }
    auto changes = rpc_.call(call, "uci", "changes", {}, task);
    if (!changes)
        return Result<OpenWrtChangePlan>::failure(changes.error());
    if (!changes.value().value("changes").isObject() ||
        !changes.value().value("changes").toObject().isEmpty())
        return Result<OpenWrtChangePlan>::failure(conflict(
            "The session already has staged UCI changes. Review them before creating another plan."));
    for (auto it = plans_.begin(); it != plans_.end();)
        if (it->expiry.hasExpired())
            it = plans_.erase(it);
        else
            ++it;
    if (plans_.size() >= 32)
        return Result<OpenWrtChangePlan>::failure(conflict("Too many unexpired change previews."));
    plans_.insert(plan.id, plan);
    return Result<OpenWrtChangePlan>::success(plan);
}
Result<QJsonObject> OpenWrtAdapter::write(const RouterCall &call, const RouterWriteRequest &request,
                                          const TaskContext &task) {
    auto found = plans_.find(request.approvalId);
    if (found == plans_.end())
        return Result<QJsonObject>::failure(conflict("Review a fresh one-use change plan first."));
    auto plan = found.value();
    plans_.erase(found);
    if (plan.expiry.hasExpired() || plan.expiresAt <= QDateTime::currentDateTimeUtc() ||
        plan.target != openWrtTarget(call) || request.resource != plan.resource ||
        request.schemaId != "openwrt." + plan.resource || request.values != plan.values)
        return Result<QJsonObject>::failure(
            conflict("The approved preview expired or its router, session or values changed."));
    if (!call.session || call.session->expiresAt < QDateTime::currentDateTimeUtc().addSecs(100))
        return Result<QJsonObject>::failure(
            conflict("Renew the router session before starting a 90-second rollback window."));
    auto board = identity(call, task);
    if (!board)
        return Result<QJsonObject>::failure(board.error());
    if (board.value().firmware != plan.firmware || !supportedOpenWrtWrites(board.value()))
        return Result<QJsonObject>::failure(conflict("The approved firmware identity changed."));
    auto methods = rpc_.methods(call, task);
    if (!methods)
        return Result<QJsonObject>::failure(methods.error());
    if (!openWrtMutationAllowed(call, plan.config, methods.value()))
        return Result<QJsonObject>::failure(
            denied("The installed change API or ACL is no longer available."));
    auto before = config(call, plan.config, task);
    if (!before)
        return before;
    if (openWrtConfigDigest(before.value()) != plan.configDigest)
        return Result<QJsonObject>::failure(
            conflict("The UCI configuration changed since preview; no mutation was sent."));
    auto changes = rpc_.call(call, "uci", "changes", {}, task);
    if (!changes)
        return changes;
    if (!changes.value().value("changes").isObject() ||
        !changes.value().value("changes").toObject().isEmpty())
        return Result<QJsonObject>::failure(
            conflict("Other staged session changes prevent safe application."));
    QJsonObject arguments{{"config", plan.config}};
    QString method;
    if (plan.action == "create") {
        method = "add";
        arguments.insert("type", plan.type);
        arguments.insert("name", plan.section);
        arguments.insert("values", plan.after);
    } else if (plan.action == "delete") {
        method = "delete";
        arguments.insert("section", plan.section);
    } else {
        method = "set";
        arguments.insert("section", plan.section);
        arguments.insert("values", plan.after);
    }
    auto staged = rpc_.call(call, "uci", method, arguments, task);
    if (!staged)
        return Result<QJsonObject>::failure(uncertain());
    auto ready = task.check();
    if (!ready)
        return Result<QJsonObject>::failure(uncertain());
    auto applied = rpc_.call(call, "uci", "apply", {{"rollback", true}, {"timeout", 90}}, task);
    if (!applied)
        return Result<QJsonObject>::failure(uncertain());
    auto after = config(call, plan.config, task);
    bool verified = bool(after);
    if (verified) {
        auto section = after.value().value(plan.section).toObject();
        if (plan.action == "delete")
            verified = !after.value().contains(plan.section);
        else {
            verified = section.value(".type") == plan.type;
            for (auto option = plan.after.begin(); option != plan.after.end(); ++option)
                if (!optionEqual(section.value(option.key()), option.value()))
                    verified = false;
        }
    }
    if (verified && plan.config == "wireless") {
        auto status = rpc_.call(call, "network.wireless", "status", {}, task);
        verified = status && wirelessMatches(status.value(), plan);
    }
    ready = task.check();
    if (!verified || !ready)
        return Result<QJsonObject>::failure(uncertain());
    auto confirmed = rpc_.call(call, "uci", "confirm", {}, task);
    if (!confirmed)
        return Result<QJsonObject>::failure(uncertain());
    if (plan.action == "create")
        ownedSections_.insert(ownershipKey(call, plan.config, plan.section),
                              openWrtConfigDigest(after.value().value(plan.section).toObject()));
    else if (plan.action == "update" &&
             ownedSections_.contains(ownershipKey(call, plan.config, plan.section)))
        ownedSections_.insert(ownershipKey(call, plan.config, plan.section),
                              openWrtConfigDigest(after.value().value(plan.section).toObject()));
    else if (plan.action == "delete")
        ownedSections_.remove(ownershipKey(call, plan.config, plan.section));
    return Result<QJsonObject>::success(
        {{"verified", true},
         {"section", plan.section},
         {"resource", plan.resource},
         {"configuration_readback", true},
         {"wireless_runtime_readback", plan.config == "wireless"},
         {"rollback_window_confirmed", true},
         {"limitation", "Configuration readback does not independently verify traffic, DNS reachability or "
                        "every firewall effect."}});
}
} // namespace netraxis

namespace netraxis {
Result<QByteArray> OpenWrtAdapter::configurationDigest(const RouterCall &call, const QString &name,
                                                       const TaskContext &task) {
    if (!QStringList{"network", "dhcp", "firewall", "wireless"}.contains(name))
        return Result<QByteArray>::failure(denied("Unsupported configuration digest."));
    auto result = config(call, name, task);
    return result ? Result<QByteArray>::success(openWrtConfigDigest(result.value()))
                  : Result<QByteArray>::failure(result.error());
}

namespace {
Result<QJsonObject> managedState(const QString &config, const QString &section, const QJsonObject &raw) {
    if (!raw.contains(section))
        return Result<QJsonObject>::success({{"exists", false}});
    auto value = raw.value(section).toObject();
    auto publicValue = publicSection(config, section, value);
    if (!publicValue)
        return publicValue;
    for (auto it = value.begin(); it != value.end();)
        if (it.key().startsWith('.') && it.key() != ".type")
            it = value.erase(it);
        else
            ++it;
    return Result<QJsonObject>::success(
        {{"exists", true},
         {"configuration", publicValue.value()},
         {"rawFingerprint", QString::fromLatin1(openWrtConfigDigest(value))}});
}
bool managedName(const QString &config, const QString &section) {
    static const QRegularExpression name("^netraxis_[a-f0-9]{32}$");
    return (config == "dhcp" || config == "firewall") && name.match(section).hasMatch();
}
} // namespace
Result<QJsonObject> OpenWrtAdapter::managedSectionState(const RouterCall &call, const QString &name,
                                                        const QString &section, const TaskContext &task) {
    if (!managedName(name, section))
        return Result<QJsonObject>::failure(denied("Select an explicitly owned Netraxis resource."));
    auto raw = config(call, name, task);
    if (!raw)
        return raw;
    return managedState(name, section, raw.value());
}
Status OpenWrtAdapter::restoreManagedOwnership(const RouterCall &call, const QString &name,
                                               const QString &section, const QString &device,
                                               const QByteArray &expected, const TaskContext &task) {
    if (!managedName(name, section) || device.isEmpty() || expected.size() != 64 ||
        QByteArray::fromHex(expected).toHex() != expected)
        return Status::failure(denied("A verified durable ownership receipt is required."));
    auto board = identity(call, task);
    if (!board)
        return Status::failure(board.error());
    if (board.value().stableDeviceId != device)
        return Status::failure(conflict("The original router identity was not re-established."));
    auto raw = config(call, name, task);
    if (!raw)
        return Status::failure(raw.error());
    auto state = managedState(name, section, raw.value());
    if (!state || state.value().value("exists") != true || openWrtConfigDigest(state.value()) != expected)
        return Status::failure(conflict("The resource changed or no longer matches its creation receipt."));
    auto type = raw.value().value(section).toObject().value(".type").toString();
    if ((name == "dhcp" && type != "host") || (name == "firewall" && type != "redirect" && type != "rule"))
        return Status::failure(
            denied("Only owned reservation, mapping and firewall resources can be recovered."));
    ownedSections_.insert(ownershipKey(call, name, section),
                          openWrtConfigDigest(raw.value().value(section).toObject()));
    return success();
}
} // namespace netraxis
