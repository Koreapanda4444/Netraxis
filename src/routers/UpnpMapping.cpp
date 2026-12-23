#include "UpnpMapping.h"
#include "CapabilityCache.h"
#include <QXmlStreamReader>
#include <QXmlStreamWriter>
namespace netraxis {
namespace {
const QStringList serviceTypes{"urn:schemas-upnp-org:service:WANIPConnection:2",
                               "urn:schemas-upnp-org:service:WANIPConnection:1",
                               "urn:schemas-upnp-org:service:WANPPPConnection:1"};
Error invalidXml() {
    return {ErrorCode::CorruptData, "The gateway returned an invalid or unsupported UPnP document.", false,
            "upnp"};
}
bool safeXml(const QByteArray &b) {
    return !b.isEmpty() && b.size() <= 262144 && !b.contains("<!DOCTYPE") && !b.contains("<!ENTITY");
}
bool sameGateway(const GatewayObservation &target, const QUrl &url) {
    auto ip = IpAddress::parse(url.host());
    return ip && ip.value() == target.gateway && url.isValid() && url.scheme() == "http" &&
           url.userInfo().isEmpty() && url.fragment().isEmpty() && url.query().isEmpty() &&
           url.toEncoded().size() <= 2048 && url.port(80) > 0;
}
RouterCall controlCall(const GatewayObservation &target, const QUrl &url) {
    auto call = target.call;
    call.profile.endpoint = url;
    call.profile.plaintextAcknowledged = true;
    call.profile.credentialRef.clear();
    call.principal.clear();
    call.session.reset();
    call.approvedPeerCertificateSha256.clear();
    call.access = std::make_shared<const RouterAccessPolicy>();
    return call;
}
Result<QByteArray> get(const GatewayObservation &target, const QUrl &url, IRouterHttpClient &http,
                       const TaskContext &task) {
    if (!sameGateway(target, url))
        return Result<QByteArray>::failure(invalidXml());
    RouterHttpRequest request;
    request.url = url;
    auto response = http.exchange(controlCall(target, url), request, task);
    if (!response)
        return Result<QByteArray>::failure(response.error());
    if (response.value().status != 200 || response.value().truncated)
        return Result<QByteArray>::failure(invalidXml());
    return Result<QByteArray>::success(response.value().body);
}
QMap<QString, QString> arguments(const MappingSpec &s) {
    return {{"NewRemoteHost", {}},
            {"NewExternalPort", QString::number(s.externalPort)},
            {"NewProtocol", s.transport == Transport::Tcp ? "TCP" : "UDP"}};
}
Result<MappingEntry> entry(const QMap<QString, QString> &m,
                           const std::optional<MappingSpec> &requested = {}) {
    bool internalOk = false, externalOk = false, lifetimeOk = false;
    const auto internal = m.value("NewInternalPort").toUInt(&internalOk),
               external =
                   requested ? requested->externalPort : m.value("NewExternalPort").toUInt(&externalOk);
    if (requested)
        externalOk = true;
    const auto lifetime = m.value("NewLeaseDuration").toULongLong(&lifetimeOk);
    auto ip = IpAddress::parse(m.value("NewInternalClient"));
    auto transport = requested ? (requested->transport == Transport::Tcp ? QString("TCP") : QString("UDP"))
                               : m.value("NewProtocol");
    if (!internalOk || !externalOk || !internal || internal > 65535 || !external || external > 65535 ||
        !lifetimeOk || lifetime > 0xffffffffULL || !ip || !ip.value().isV4() ||
        (transport != "TCP" && transport != "UDP") ||
        (m.value("NewEnabled") != "0" && m.value("NewEnabled") != "1") ||
        m.value("NewPortMappingDescription").size() > 256)
        return Result<MappingEntry>::failure(invalidXml());
    MappingEntry out;
    out.spec = requested ? *requested : MappingSpec{};
    out.spec.transport = transport == "TCP" ? Transport::Tcp : Transport::Udp;
    out.spec.internalPort = internal;
    out.spec.externalPort = external;
    out.spec.lifetimeSeconds = quint32(lifetime);
    out.internalAddress = ip.value().text();
    out.description = m.value("NewPortMappingDescription");
    out.remoteHost = m.value("NewRemoteHost");
    out.enabled = m.value("NewEnabled") == "1";
    return Result<MappingEntry>::success(out);
}
bool owned(const MappingEntry &entry, const MappingSpec &spec, const GatewayObservation &target) {
    return entry.enabled && entry.internalAddress == target.source.text() &&
           entry.spec.internalPort == spec.internalPort && entry.spec.externalPort == spec.externalPort &&
           entry.spec.transport == spec.transport && entry.remoteHost.isEmpty() &&
           entry.description == "Netraxis:" + spec.ownerId.toString(QUuid::WithoutBraces);
}
} // namespace
Result<QVector<QUrl>> parseSsdpLocations(const GatewayObservation &target,
                                         const QVector<GatewayDatagram> &packets) {
    if (packets.size() > 16)
        return Result<QVector<QUrl>>::failure(invalidXml());
    QVector<QUrl> urls;
    for (const auto &packet : packets) {
        if (packet.sender != target.gateway.native() || packet.payload.size() > 8192)
            continue;
        const auto lines = packet.payload.split('\n');
        if (lines.isEmpty() || !lines.first().trimmed().startsWith("HTTP/1.1 200"))
            continue;
        QMap<QByteArray, QByteArray> headers;
        bool duplicate = false;
        for (int i = 1; i < lines.size() && i < 64; ++i) {
            auto line = lines[i].trimmed();
            int colon = line.indexOf(':');
            if (colon <= 0)
                continue;
            auto key = line.left(colon).toLower();
            if (headers.contains(key))
                duplicate = true;
            headers.insert(key, line.mid(colon + 1).trimmed());
        }
        QUrl url(QString::fromUtf8(headers.value("location")));
        if (!duplicate && sameGateway(target, url) && !urls.contains(url))
            urls.push_back(url);
    }
    return urls.isEmpty() ? Result<QVector<QUrl>>::failure(
                                {ErrorCode::Unsupported,
                                 "No IGD description was reported by the selected gateway.", false, "upnp"})
                          : Result<QVector<QUrl>>::success(urls);
}
Result<QVector<UpnpService>> parseIgdDescription(const GatewayObservation &target, const QUrl &location,
                                                 const QByteArray &body) {
    if (!safeXml(body) || !sameGateway(target, location))
        return Result<QVector<UpnpService>>::failure(invalidXml());
    QXmlStreamReader xml(body);
    QVector<UpnpService> services;
    QUrl base = location;
    int depth = 0;
    while (!xml.atEnd()) {
        xml.readNext();
        if (xml.isStartElement()) {
            if (++depth > 32)
                return Result<QVector<UpnpService>>::failure(invalidXml());
            if (xml.name() == "URLBase") {
                auto declared = QUrl(xml.readElementText());
                --depth;
                if (!sameGateway(target, declared))
                    return Result<QVector<UpnpService>>::failure(invalidXml());
                base = declared;
            } else if (xml.name() == "service") {
                UpnpService service;
                service.descriptionUrl = location;
                QString control, schema;
                while (xml.readNextStartElement()) {
                    const auto name = xml.name().toString();
                    if (name == "serviceType")
                        service.type = xml.readElementText();
                    else if (name == "controlURL")
                        control = xml.readElementText();
                    else if (name == "SCPDURL")
                        schema = xml.readElementText();
                    else
                        xml.skipCurrentElement();
                }
                --depth;
                service.controlUrl = base.resolved(QUrl(control));
                service.schemaUrl = base.resolved(QUrl(schema));
                if (serviceTypes.contains(service.type) && !control.isEmpty() && !schema.isEmpty() &&
                    sameGateway(target, service.controlUrl) && sameGateway(target, service.schemaUrl))
                    services.push_back(service);
                if (services.size() > 16)
                    return Result<QVector<UpnpService>>::failure(invalidXml());
            }
        } else if (xml.isEndElement())
            --depth;
    }
    if (xml.hasError() || services.isEmpty())
        return Result<QVector<UpnpService>>::failure(invalidXml());
    std::sort(services.begin(), services.end(), [](const auto &a, const auto &b) {
        return serviceTypes.indexOf(a.type) < serviceTypes.indexOf(b.type);
    });
    return Result<QVector<UpnpService>>::success(services);
}
Result<QSet<QString>> parseUpnpActions(const QByteArray &body) {
    if (!safeXml(body))
        return Result<QSet<QString>>::failure(invalidXml());
    QXmlStreamReader xml(body);
    QSet<QString> actions;
    int depth = 0;
    while (!xml.atEnd()) {
        xml.readNext();
        if (xml.isStartElement()) {
            if (++depth > 32)
                return Result<QSet<QString>>::failure(invalidXml());
            if (xml.name() == "action") {
                while (xml.readNextStartElement()) {
                    if (xml.name() == "name") {
                        auto name = xml.readElementText();
                        if (name.size() > 128 || actions.size() >= 128)
                            return Result<QSet<QString>>::failure(invalidXml());
                        actions.insert(name);
                    } else
                        xml.skipCurrentElement();
                }
                --depth;
            }
        } else if (xml.isEndElement())
            --depth;
    }
    return xml.hasError() ? Result<QSet<QString>>::failure(invalidXml())
                          : Result<QSet<QString>>::success(actions);
}
Result<UpnpService> UpnpMappingProvider::discover(const GatewayObservation &target, IGatewayDatagrams &udp,
                                                  IRouterHttpClient &http, const TaskContext &task) {
    auto valid = target.validate();
    if (!valid)
        return Result<UpnpService>::failure(valid.error());
    const QByteArray request =
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: "
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    auto replies = udp.exchange(target, 1900, request, true, task);
    if (!replies)
        return Result<UpnpService>::failure(replies.error());
    auto locations = parseSsdpLocations(target, replies.value());
    if (!locations)
        return Result<UpnpService>::failure(locations.error());
    int queried = 0;
    for (const auto &location : locations.value()) {
        if (++queried > 4)
            break;
        auto description = get(target, location, http, task);
        if (!description)
            continue;
        auto services = parseIgdDescription(target, location, description.value());
        if (!services)
            continue;
        for (auto service : services.value()) {
            auto schema = get(target, service.schemaUrl, http, task);
            if (!schema)
                continue;
            auto actions = parseUpnpActions(schema.value());
            if (actions && actions.value().contains("GetSpecificPortMappingEntry")) {
                service.actions = actions.value();
                return Result<UpnpService>::success(service);
            }
        }
    }
    return Result<UpnpService>::failure(
        {ErrorCode::Unsupported,
         "The selected gateway did not report a compatible IGD service and action schema.", false, "upnp"});
}
UpnpMappingProvider::UpnpMappingProvider(UpnpService service, const GatewayObservation &target,
                                         std::shared_ptr<IRouterHttpClient> http)
    : service_(std::move(service)), network_(target.call.workspace.environmentSignature),
      profile_(capabilityCacheKey(target.call).profileRevision),
      http_(http ? std::move(http) : std::make_shared<NativeRouterHttpClient>()) {}
Result<QMap<QString, QString>> UpnpMappingProvider::soap(const GatewayObservation &target,
                                                         const QString &action,
                                                         const QMap<QString, QString> &arguments,
                                                         const TaskContext &task) {
    auto valid = target.validate();
    if (!valid)
        return Result<QMap<QString, QString>>::failure(valid.error());
    if (network_ != target.call.workspace.environmentSignature ||
        profile_ != capabilityCacheKey(target.call).profileRevision ||
        !sameGateway(target, service_.controlUrl) || !service_.actions.contains(action) ||
        !serviceTypes.contains(service_.type))
        return Result<QMap<QString, QString>>::failure(
            {ErrorCode::Unsupported, "This IGD action was not reported for the current gateway context.",
             false, "upnp"});
    QByteArray body;
    QXmlStreamWriter xml(&body);
    xml.writeStartDocument();
    xml.writeStartElement("s:Envelope");
    xml.writeNamespace("http://schemas.xmlsoap.org/soap/envelope/", "s");
    xml.writeAttribute("s:encodingStyle", "http://schemas.xmlsoap.org/soap/encoding/");
    xml.writeStartElement("s:Body");
    xml.writeStartElement("u:" + action);
    xml.writeNamespace(service_.type, "u");
    for (auto it = arguments.cbegin(); it != arguments.cend(); ++it)
        xml.writeTextElement(it.key(), it.value());
    xml.writeEndElement();
    xml.writeEndElement();
    xml.writeEndElement();
    xml.writeEndDocument();
    RouterHttpRequest request;
    request.url = service_.controlUrl;
    request.method = "POST";
    request.body = body;
    request.headers = {{"Content-Type", "text/xml; charset=\"utf-8\""},
                       {"SOAPAction", ("\"" + service_.type + "#" + action + "\"").toUtf8()}};
    auto response = http_->exchange(controlCall(target, request.url), request, task);
    if (!response)
        return Result<QMap<QString, QString>>::failure(response.error());
    if (!safeXml(response.value().body) || response.value().truncated)
        return Result<QMap<QString, QString>>::failure(invalidXml());
    QXmlStreamReader parser(response.value().body);
    QMap<QString, QString> values;
    bool matched = false, fault = false;
    int depth = 0;
    while (!parser.atEnd()) {
        parser.readNext();
        if (parser.isStartElement()) {
            if (++depth > 32)
                return Result<QMap<QString, QString>>::failure(invalidXml());
            auto name = parser.name().toString();
            if (name == action + "Response" && parser.namespaceUri() == service_.type)
                matched = true;
            if (name == "Fault")
                fault = true;
            if (name.startsWith("New") || name == "errorCode") {
                auto text = parser.readElementText();
                --depth;
                if (text.size() > 1024 || values.contains(name) || values.size() >= 32)
                    return Result<QMap<QString, QString>>::failure(invalidXml());
                values.insert(name, text);
            }
        } else if (parser.isEndElement())
            --depth;
    }
    if (parser.hasError())
        return Result<QMap<QString, QString>>::failure(invalidXml());
    if (fault) {
        bool ok = false;
        int code = values.value("errorCode").toInt(&ok);
        if (!ok)
            return Result<QMap<QString, QString>>::failure(invalidXml());
        return Result<QMap<QString, QString>>::failure(
            {code == 606                  ? ErrorCode::PermissionDenied
             : code == 713 || code == 714 ? ErrorCode::Unsupported
                                          : ErrorCode::Conflict,
             "The gateway rejected the UPnP action (code " + QString::number(code) + ").", false,
             "upnp_" + QString::number(code)});
    }
    if (!matched || response.value().status != 200)
        return Result<QMap<QString, QString>>::failure(invalidXml());
    return Result<QMap<QString, QString>>::success(values);
}
Result<MappingEntry> UpnpMappingProvider::specific(const GatewayObservation &target, const MappingSpec &spec,
                                                   const TaskContext &task) {
    auto response = soap(target, "GetSpecificPortMappingEntry", arguments(spec), task);
    return response ? entry(response.value(), spec) : Result<MappingEntry>::failure(response.error());
}
Result<MappingInventory> UpnpMappingProvider::inventory(const GatewayObservation &target,
                                                        const TaskContext &task) {
    MappingInventory result;
    for (int i = 0; i < 128; ++i) {
        auto response =
            soap(target, "GetGenericPortMappingEntry", {{"NewPortMappingIndex", QString::number(i)}}, task);
        if (!response) {
            if (response.error().component == "upnp_713") {
                result.complete = true;
                return Result<MappingInventory>::success(result);
            }
            return Result<MappingInventory>::failure(response.error());
        }
        auto mapped = entry(response.value());
        if (!mapped)
            return Result<MappingInventory>::failure(mapped.error());
        result.entries.push_back(mapped.value());
    }
    result.limitation = "Inventory is limited to 128 entries and is partial.";
    return Result<MappingInventory>::success(result);
}
Result<MappingLease> UpnpMappingProvider::create(const GatewayObservation &target, const MappingSpec &spec,
                                                 const TaskContext &task) {
    auto valid = spec.validate();
    if (!valid)
        return Result<MappingLease>::failure(valid.error());
    if (!target.source.isV4())
        return Result<MappingLease>::failure(
            {ErrorCode::Unsupported, "This IGD provider requires an IPv4 local client.", false, "upnp"});
    auto before = specific(target, spec, task);
    if (before || before.error().component != "upnp_714")
        return Result<MappingLease>::failure(
            before
                ? Error{ErrorCode::Conflict,
                        "The external port already has a mapping; it will not be overwritten.", false, "upnp"}
                : before.error());
    auto args = arguments(spec);
    args.insert("NewInternalPort", QString::number(spec.internalPort));
    args.insert("NewInternalClient", target.source.text());
    args.insert("NewEnabled", "1");
    args.insert("NewPortMappingDescription", "Netraxis:" + spec.ownerId.toString(QUuid::WithoutBraces));
    args.insert("NewLeaseDuration", QString::number(spec.lifetimeSeconds));
    auto added = soap(target, "AddPortMapping", args, task);
    if (!added)
        return Result<MappingLease>::failure(added.error());
    auto after = specific(target, spec, task);
    if (!after || !owned(after.value(), spec, target) || after.value().spec.lifetimeSeconds == 0 ||
        after.value().spec.lifetimeSeconds > 86400)
        return Result<MappingLease>::failure(
            {ErrorCode::Conflict,
             "The create result could not be verified. It will not be repeated automatically.", false,
             "mapping_uncertain"});
    after.value().owned = true;
    return Result<MappingLease>::success(makeMappingLease(target, protocol(), after.value()));
}
Result<MappingLease> UpnpMappingProvider::renew(const GatewayObservation &target, const MappingLease &lease,
                                                const TaskContext &task) {
    if (!lease.validFor(target) || lease.protocol != protocol())
        return Result<MappingLease>::failure(
            {ErrorCode::Conflict, "The owned lease expired or its network changed.", false, "upnp"});
    auto before = specific(target, lease.entry.spec, task);
    if (!before || !owned(before.value(), lease.entry.spec, target))
        return Result<MappingLease>::failure(
            {ErrorCode::Conflict, "The mapping no longer matches this application's recorded ownership.",
             false, "upnp"});
    auto args = arguments(lease.entry.spec);
    args.insert("NewInternalPort", QString::number(lease.entry.spec.internalPort));
    args.insert("NewInternalClient", target.source.text());
    args.insert("NewEnabled", "1");
    args.insert("NewPortMappingDescription", lease.entry.description);
    args.insert("NewLeaseDuration", QString::number(qMax<quint32>(60, lease.entry.spec.lifetimeSeconds)));
    auto updated = soap(target, "AddPortMapping", args, task);
    if (!updated)
        return Result<MappingLease>::failure(updated.error());
    auto after = specific(target, lease.entry.spec, task);
    if (!after || !owned(after.value(), lease.entry.spec, target) || !after.value().spec.lifetimeSeconds ||
        after.value().spec.lifetimeSeconds > 86400)
        return Result<MappingLease>::failure({ErrorCode::Conflict,
                                              "Renewal readback failed; the mapping is uncertain.", false,
                                              "mapping_uncertain"});
    after.value().owned = true;
    return Result<MappingLease>::success(makeMappingLease(target, protocol(), after.value()));
}
Status UpnpMappingProvider::remove(const GatewayObservation &target, const MappingLease &lease,
                                   const TaskContext &task) {
    if (!lease.validFor(target) || lease.protocol != protocol())
        return Status::failure(
            {ErrorCode::Conflict, "Only a current owned mapping can be deleted.", false, "upnp"});
    auto before = specific(target, lease.entry.spec, task);
    if (!before || !owned(before.value(), lease.entry.spec, target))
        return Status::failure(
            {ErrorCode::Conflict, "The mapping changed; deletion was refused.", false, "upnp"});
    auto removed = soap(target, "DeletePortMapping", arguments(lease.entry.spec), task);
    if (!removed)
        return removed ? success() : Status::failure(removed.error());
    auto after = specific(target, lease.entry.spec, task);
    return !after && after.error().component == "upnp_714"
               ? success()
               : Status::failure({ErrorCode::Conflict,
                                  "Deletion could not be verified; it will not be repeated automatically.",
                                  false, "mapping_uncertain"});
}
} // namespace netraxis
