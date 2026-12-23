#include "OpenWrtAdapter.h"
#include "domain/DhcpModels.h"
#include "RouterRetry.h"
#include <QJsonArray>
namespace netraxis {
AdapterDescriptor OpenWrtAdapter::descriptor() const {
    return {"openwrt", "OpenWrt rpcd / ubus", "1.0.0", {"https", "http"}, 100};
}
Result<RouterSession> OpenWrtAdapter::authenticate(const RouterCall &call, const SecretValue &password,
                                                   const TaskContext &task) {
    if (call.principal.isEmpty() || call.principal.size() > 256 || password.bytes().empty() ||
        password.bytes().size() > 4096)
        return Result<RouterSession>::failure({ErrorCode::InvalidInput,
                                               "An OpenWrt account and password are required.", false,
                                               "openwrt_auth"});
    QString secret = QString::fromUtf8(reinterpret_cast<const char *>(password.bytes().data()),
                                       qsizetype(password.bytes().size()));
    auto login =
        rpc_.call(call, "session", "login",
                  {{"username", call.principal}, {"password", secret}, {"timeout", 300}}, task, true);
    secret.fill(QChar::Null);
    if (!login)
        return Result<RouterSession>::failure(login.error());
    auto token = login.value().value("ubus_rpc_session").toString().toLatin1();
    auto lifetime = login.value().value("expires");
    auto scopes = parseOpenWrtAcls(login.value().value("acls").toObject());
    if (token.size() != 32 || QByteArray::fromHex(token).toHex() != token || token == QByteArray(32, '0') ||
        !scopes || !lifetime.isDouble() || lifetime.toDouble() < 1 || lifetime.toDouble() > 86400 ||
        lifetime.toDouble() != lifetime.toInt())
        return Result<RouterSession>::failure(
            {ErrorCode::CorruptData, "The OpenWrt login response lacks a valid session, lifetime or ACL.",
             false, "openwrt_auth"});
    RouterSession session;
    session.id = QUuid::createUuid();
    session.routerId = call.profile.id;
    session.principal = call.principal;
    session.expiresAt = QDateTime::currentDateTimeUtc().addSecs(lifetime.toInt());
    session.scopes = scopes.value();
    session.token = std::make_shared<SecretValue>(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char *>(token.constData()), size_t(token.size())));
    token.fill(0);
    session.administrator =
        openWrtAllows(session, "ubus", "*", "*") && openWrtAllows(session, "uci", "*", "write");
    auto authorized = call;
    authorized.session = std::make_shared<const RouterSession>(session);
    auto board = identity(authorized, task);
    if (!board) {
        logout(authorized, session, task);
        return Result<RouterSession>::failure(board.error());
    }
    return Result<RouterSession>::success(session);
}
Status OpenWrtAdapter::logout(const RouterCall &call, const RouterSession &session, const TaskContext &task) {
    auto active = call;
    active.session = std::make_shared<const RouterSession>(session);
    auto result = rpc_.call(active, "session", "destroy", {}, task);
    return result ? success() : Status::failure(result.error());
}
Result<RouterIdentity> OpenWrtAdapter::identity(const RouterCall &call, const TaskContext &task) {
    auto result = rpc_.call(call, "system", "board", {}, task);
    return result ? normalizeOpenWrtIdentity(call, result.value())
                  : Result<RouterIdentity>::failure(result.error());
}
Result<QJsonObject> OpenWrtAdapter::config(const RouterCall &call, const QString &name,
                                           const TaskContext &task) {
    if (!call.session || !openWrtAllows(*call.session, "uci", name, "read"))
        return Result<QJsonObject>::failure(
            {ErrorCode::PermissionDenied, "The session ACL did not grant access to this UCI configuration.",
             false, "openwrt_acl"});
    auto response = rpc_.call(call, "uci", "get", {{"config", name}}, task);
    if (!response)
        return response;
    if (!response.value().value("values").isObject())
        return Result<QJsonObject>::failure({ErrorCode::CorruptData,
                                             "The UCI response does not contain a section object.", false,
                                             "openwrt_data"});
    return Result<QJsonObject>::success(response.value().value("values").toObject());
}
Result<QJsonObject> OpenWrtAdapter::read(const RouterCall &call, const QString &resource,
                                         const TaskContext &task) {
    if (resource == "system") {
        auto response = rpc_.call(call, "system", "info", {}, task);
        if (response &&
            (!response.value().value("uptime").isDouble() || response.value().value("uptime").toDouble() < 0))
            return Result<QJsonObject>::failure({ErrorCode::CorruptData,
                                                 "The system runtime reply lacks an uptime value.", false,
                                                 "openwrt_data"});
        return response ? publicOpenWrtRuntime(response.value()) : response;
    }
    if (resource == "interfaces" || resource == "routes") {
        auto response = rpc_.call(call, "network.interface", "dump", {}, task);
        if (!response)
            return response;
        if (!response.value().value("interface").isArray())
            return Result<QJsonObject>::failure({ErrorCode::CorruptData,
                                                 "The network runtime response lacks interface records.",
                                                 false, "openwrt_data"});
        auto normalized = publicOpenWrtRuntime(response.value());
        if (normalized)
            normalized.value().insert(
                "view", resource == "routes"
                            ? "Runtime interface routes; persistent UCI routes are a separate view."
                            : "Runtime interfaces, addresses, WAN/LAN state and reported DNS; labels are not "
                              "inferred from names.");
        return normalized;
    }
    if (resource == "dhcp-leases") {
        auto response = rpc_.call(call, "luci-rpc", "getDHCPLeases", {{"family", 0}}, task);
        return response ? normalizeOpenWrtLeases(call, response.value()) : response;
    }
    QString name;
    QStringList types;
    if (resource == "network")
        name = "network";
    else if (resource == "dhcp-pools") {
        name = "dhcp";
        types = {"dhcp"};
    } else if (resource == "reservations") {
        name = "dhcp";
        types = {"host"};
    } else if (resource == "dns") {
        name = "network";
        types = {"interface"};
    } else if (resource == "nat" || resource == "port-forwards") {
        name = "firewall";
        types = {"redirect", "zone"};
    } else if (resource == "firewall") {
        name = "firewall";
        types = {"rule", "zone"};
    } else if (resource == "wifi")
        name = "wireless";
    else
        return Result<QJsonObject>::failure({ErrorCode::Unsupported,
                                             "This OpenWrt resource is outside the supported API subset.",
                                             false, "openwrt_api"});
    auto values = config(call, name, task);
    if (!values)
        return values;
    auto normalized = publicOpenWrtConfig(name, values.value(), types);
    if (!normalized)
        return normalized;
    if (resource == "reservations") {
        QJsonArray reservations;
        int omitted = 0;
        for (auto it = values.value().begin(); it != values.value().end(); ++it) {
            auto section = it.value().toObject();
            if (section.value(".type") != "host")
                continue;
            auto ip = IpAddress::parse(section.value("ip").toString());
            auto mac = section.value("mac").toString();
            mac.remove(':');
            auto hardware = QByteArray::fromHex(mac.toLatin1());
            if (!ip || QString::fromLatin1(hardware.toHex()).compare(mac, Qt::CaseInsensitive)) {
                ++omitted;
                continue;
            }
            DhcpReservation entry{QUuid::createUuidV5(call.profile.id, it.key().toUtf8()),
                                  call.profile.id,
                                  call.workspace.workspaceId,
                                  hardware,
                                  ip.value(),
                                  section.value("name").toString(),
                                  true,
                                  openWrtEvidence(call, "uci.get.dhcp")};
            if (!entry.validate()) {
                ++omitted;
                continue;
            }
            auto record = entry.toJson();
            record.insert("section", it.key());
            reservations << record;
        }
        normalized.value().insert("reservations", reservations);
        normalized.value().insert("omitted_unsupported_reservations", omitted);
    }
    return normalized;
}
Result<QVector<QJsonObject>> OpenWrtAdapter::list(const RouterCall &call, const QString &resource,
                                                  const TaskContext &task) {
    auto result = read(call, resource, task);
    if (!result)
        return Result<QVector<QJsonObject>>::failure(result.error());
    QVector<QJsonObject> entries;
    for (const auto &key : {"leases", "reservations", "sections", "interface"})
        if (result.value().value(key).isArray()) {
            for (const auto &entry : result.value().value(key).toArray())
                if (entry.isObject())
                    entries << entry.toObject();
            return Result<QVector<QJsonObject>>::success(entries);
        }
    return Result<QVector<QJsonObject>>::failure(
        {ErrorCode::Unsupported, "This resource is not a collection.", false, "openwrt_api"});
}
Result<RouterProbeReport> OpenWrtAdapter::probe(const RouterCall &call, const TaskContext &task) {
    auto board = identity(call, task);
    if (!board)
        return Result<RouterProbeReport>::failure(board.error());
    auto methods = rpc_.methods(call, task);
    if (!methods)
        return Result<RouterProbeReport>::failure(methods.error());
    RouterProbeReport report;
    report.identity = board.value();
    report.checkedAt = QDateTime::currentDateTimeUtc();
    report.revision = "openwrt-ubus-v1";
    report.authenticated = true;
    report.administrator = call.session && call.session->administrator;
    report.peerCertificateSha256 = call.session ? call.session->peerCertificateSha256 : QByteArray{};
    report.transportDetail =
        "The configured endpoint reported OpenWrt and its installed ubus methods. Each feature requires its "
        "own successful API read and session ACL; no shell or alternate endpoint is used.";
    report.capabilities =
        unknownRouterCapabilities("The installed API did not provide a verified feature contract.");
    QMap<RouterCapabilityKind, QString> resources{{RouterCapabilityKind::Connectivity, {}},
                                                  {RouterCapabilityKind::Identity, {}},
                                                  {RouterCapabilityKind::Interfaces, "interfaces"},
                                                  {RouterCapabilityKind::Routes, "routes"},
                                                  {RouterCapabilityKind::DhcpLeases, "dhcp-leases"},
                                                  {RouterCapabilityKind::DhcpReservations, "reservations"},
                                                  {RouterCapabilityKind::Dns, "dns"},
                                                  {RouterCapabilityKind::Nat, "nat"},
                                                  {RouterCapabilityKind::PortMappings, "port-forwards"},
                                                  {RouterCapabilityKind::Firewall, "firewall"},
                                                  {RouterCapabilityKind::WiFi, "wifi"}};
    for (auto &capability : report.capabilities) {
        if (!resources.contains(capability.kind)) {
            capability.state = {Availability::Unsupported, Verification::Skipped,
                                "This adapter does not implement this feature."};
            continue;
        }
        auto resource = resources.value(capability.kind);
        auto data = resource.isEmpty() ? Result<QJsonObject>::success({})
                                       : runRouterRead<QJsonObject>(AdapterOperation::Read, task, [&] {
                                             return read(call, resource, task);
                                         });
        capability.requiresAuthentication = true;
        if (data) {
            capability.canRead = true;
            capability.evidence = openWrtEvidence(call, resource.isEmpty() ? "system.board" : resource);
            capability.state = {Availability::ReadOnly, Verification::Healthy,
                                "The installed OpenWrt API returned a supported read contract."};
            capability.limitation =
                "Device-reported data; hardware behavior has not been verified on a physical router.";
        } else
            capability.state = {data.error().code == ErrorCode::PermissionDenied ? Availability::RequiresAuth
                                                                                 : Availability::Unsupported,
                                Verification::Skipped,
                                "The required API read was unavailable or denied; no fallback is used."};
    }
    if (supportedOpenWrtWrites(board.value())) {
        auto configs = mutationConfigs(call, task);
        if (configs) {
            report.schemas = openWrtSchemas(call, board.value(), methods.value(), configs.value());
            for (auto &capability : report.capabilities)
                for (const auto &schema : report.schemas)
                    if (schema.capability == capability.kind && capability.canRead) {
                        capability.canWrite = true;
                        capability.state = {Availability::Supported, Verification::Healthy,
                                            "Installed methods, stable firmware and session ACL permit the "
                                            "guarded setting subset."};
                        capability.evidence =
                            openWrtEvidence(call, "uci.change-contract", Availability::Supported);
                        capability.limitation =
                            "Preview, explicit approval, one-use plans and verified readback are required. "
                            "Only this session's created reservations/forwards/rules are editable; existing "
                            "DNS and AP/radio settings have separate constrained forms. Physical-router "
                            "behavior remains unverified.";
                    }
        }
    }
    auto valid = report.validate(call.profile.id);
    return valid ? Result<RouterProbeReport>::success(report)
                 : Result<RouterProbeReport>::failure(valid.error());
}
} // namespace netraxis
