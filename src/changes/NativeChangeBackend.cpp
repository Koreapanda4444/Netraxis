#include "NativeChangeBackend.h"
#include "platform/base/PlatformTransaction.h"
#include "workspaces/NetworkFingerprintBuilder.h"
#include <QJsonArray>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QRegularExpression>
#include <algorithm>
#include <chrono>
namespace netraxis {
namespace {
Error invalid(const QString &s) { return {ErrorCode::Conflict, s, false, "change_backend"}; }
Evidence observed(const QUuid &id, const QString &source, const QString &authority,
                  EvidenceKind kind = EvidenceKind::Observed) {
    Evidence e;
    e.id = QUuid::createUuid();
    e.subjectId = id;
    e.kind = kind;
    e.source = source;
    e.authority = authority;
    e.observedAt = QDateTime::currentDateTimeUtc();
    e.validForMs = 30000;
    e.capability = Availability::ReadOnly;
    return e;
}
QByteArray signature(const PlatformSnapshot &s) {
    auto networks = NetworkFingerprintBuilder::build(s);
    if (!networks)
        return {};
    QStringList keys;
    for (const auto &n : networks.value())
        keys << n.nativeInterfaceId + "/" + QString::fromLatin1(n.digest());
    keys.sort();
    return QCryptographicHash::hash(keys.join('\n').toUtf8(), QCryptographicHash::Sha256).toHex();
}
template <class T> void section(PlatformSection<T> &s, Result<QVector<Observation<T>>> r) {
    if (!r) {
        s.error = r.error();
        return;
    }
    s.observations = r.value();
    s.state = {Availability::ReadOnly, Verification::Healthy, {}};
    for (const auto &o : r.value())
        if (o.evidence.errorCode)
            s.state.verification = Verification::Degraded;
}
Status lock(std::unique_lock<std::timed_mutex> &gate, const TaskContext &t) {
    while (!gate.try_lock_for(std::chrono::milliseconds(25))) {
        auto c = t.check();
        if (!c)
            return c;
    }
    return t.check();
}
QString configName(SettingKind kind) { return kind == SettingKind::DhcpReservation ? "dhcp" : "firewall"; }
QString schemaName(const PlannedSetting &s) {
    if (s.kind == SettingKind::DhcpReservation)
        return "openwrt.reservation";
    if (s.kind == SettingKind::PortMapping)
        return "openwrt.port-forward";
    return s.desired.value("schemaId").toString();
}
QJsonObject routerValues(const PlannedSetting &s, const QString &resource) {
    auto d = s.desired;
    QJsonObject v{{"action", s.operation}, {"section", resource}};
    if (s.operation == "delete")
        return v;
    v.insert("name", d.value("name"));
    if (s.kind == SettingKind::DhcpReservation) {
        v.insert("mac", d.value("mac"));
        v.insert("ip", d.value("address"));
    } else if (s.kind == SettingKind::PortMapping) {
        v.insert("src", d.value("sourceZone"));
        v.insert("dest", d.value("destinationZone"));
        v.insert("proto", d.value("transport").toInt() == int(Transport::Tcp) ? "tcp" : "udp");
        v.insert("external_port", d.value("externalPort"));
        v.insert("internal_port", d.value("internalPort"));
        v.insert("ip", d.value("targetAddress"));
    }
    return v;
}
RouterCapabilityKind capability(SettingKind kind) {
    return kind == SettingKind::DhcpReservation ? RouterCapabilityKind::DhcpReservations
           : kind == SettingKind::PortMapping   ? RouterCapabilityKind::PortMappings
                                                : RouterCapabilityKind::Firewall;
}
QJsonObject expectedRouterState(const OpenWrtChangePlan &p) {
    if (p.action == "delete")
        return {{"exists", false}};
    auto raw = p.after;
    raw.insert(".type", p.type);
    auto safe = publicOpenWrtConfig(p.config, {{p.section, raw}});
    if (!safe)
        return {};
    return {{"exists", true},
            {"configuration", safe.value().value("sections").toArray().at(0).toObject()},
            {"rawFingerprint", QString::fromLatin1(openWrtConfigDigest(raw))}};
}
QByteArray pathRevision(const QJsonObject &interfaces, const QJsonObject &firewall) {
    QJsonArray rows, zones;
    for (const auto &j : interfaces.value("interface").toArray()) {
        auto o = j.toObject();
        QJsonObject n;
        for (const auto &key : {"interface", "up", "device", "l3_device"})
            if (o.contains(key))
                n.insert(key, o.value(key));
        for (const auto &key : {"ipv4-address", "ipv6-address"}) {
            QJsonArray addresses;
            for (const auto &a : o.value(key).toArray()) {
                auto ip = a.toObject();
                addresses << QJsonObject{{"address", ip.value("address")}, {"mask", ip.value("mask")}};
            }
            n.insert(key, addresses);
        }
        QJsonArray routes;
        for (const auto &r : o.value("route").toArray()) {
            auto route = r.toObject();
            QJsonObject normalized;
            for (const auto &key : {"target", "mask", "nexthop", "metric", "table", "source"})
                if (route.contains(key))
                    normalized.insert(key, route.value(key));
            routes << normalized;
        }
        n.insert("route", routes);
        rows << n;
    }
    for (const auto &j : firewall.value("sections").toArray()) {
        auto s = j.toObject();
        if (s.value("type") == "zone")
            zones << s;
    }
    return publicationDigest({{"interfaces", rows}, {"zones", zones}});
}
struct RouterRead {
    ChangeTarget target;
    RouterProbeReport report;
    RouterTopologyFacts facts;
    QJsonObject interfaces, firewall;
};
Result<RouterRead> readRouter(ChangeRouterEndpoint &e, const TaskContext &t) {
    auto *open = dynamic_cast<OpenWrtAdapter *>(e.handle.adapter.get());
    if (!open || e.call.profile.adapterId != "openwrt")
        return Result<RouterRead>::failure({ErrorCode::Unsupported,
                                            "This adapter has no verified publication execution contract.",
                                            false, "change_backend"});
    auto identity = open->identity(e.call, t);
    if (!identity)
        return Result<RouterRead>::failure(identity.error());
    if (identity.value().stableDeviceId.isEmpty())
        return Result<RouterRead>::failure(invalid(
            "The router does not report a stable device identity; automatic changes remain blocked."));
    if (!e.call.firmware.isEmpty() && e.call.firmware != identity.value().firmware)
        return Result<RouterRead>::failure(
            invalid("Router firmware changed. Diagnose and prepare a new plan."));
    e.call.firmware = identity.value().firmware;
    auto report = open->probe(e.call, t);
    if (!report)
        return Result<RouterRead>::failure(report.error());
    auto interfaces = open->read(e.call, "interfaces", t);
    if (!interfaces)
        return Result<RouterRead>::failure(interfaces.error());
    auto firewall = open->read(e.call, "firewall", t);
    if (!firewall)
        return Result<RouterRead>::failure(firewall.error());
    auto facts = RouterTopologyFacts::openWrt(e.call.profile.id, identity.value().stableDeviceId,
                                              interfaces.value(), firewall.value(),
                                              openWrtEvidence(e.call, "Topology and firewall preflight"));
    if (!facts)
        return Result<RouterRead>::failure(facts.error());
    RouterRead r;
    r.report = report.value();
    r.facts = facts.value();
    r.interfaces = interfaces.value();
    r.firewall = firewall.value();
    r.target = {e.call.profile.id,
                "openwrt",
                identity.value().stableDeviceId,
                identity.value().firmware,
                capabilityCacheKey(e.call).profileRevision,
                e.call.sessionEpoch,
                {}};
    r.target.pathRevision = pathRevision(r.interfaces, r.firewall);
    return Result<RouterRead>::success(r);
}
} // namespace
QJsonObject nativeFirewallState(const FirewallSettings &settings) {
    if (settings.rules.isEmpty())
        return {{"exists", false}};
    QVector<FirewallRule> rules = settings.rules;
    std::sort(rules.begin(), rules.end(),
              [](const auto &a, const auto &b) { return a.id.toString() < b.id.toString(); });
    QJsonArray a;
    for (const auto &r : rules) {
        QJsonArray ports, peers;
        auto p = r.ports;
        std::sort(p.begin(), p.end());
        for (auto port : p)
            ports << port;
        QStringList prefixes;
        for (const auto &peer : r.peers)
            prefixes << peer.text();
        prefixes.sort();
        for (const auto &peer : prefixes)
            peers << peer;
        a << QJsonObject{{"id", r.id.toString()},
                         {"owner", r.ownerId.toString()},
                         {"name", r.name},
                         {"action", int(r.action)},
                         {"direction", int(r.direction)},
                         {"transport", r.transport ? int(*r.transport) : -1},
                         {"ports", ports},
                         {"peers", peers}};
    }
    return {{"exists", true},
            {"configuration", QJsonObject{{"owner", settings.ownerId.toString()}, {"rules", a}}}};
}
NativeChangeBackend::NativeChangeBackend(std::shared_ptr<INetworkPlatform> p, WorkspaceContext c,
                                         std::shared_ptr<std::atomic_bool> a,
                                         QMap<QUuid, ChangeRouterEndpoint> r)
    : platform_(std::move(p)), context_(std::move(c)), alive_(std::move(a)), routers_(std::move(r)) {}
Result<WorkspaceContext> NativeChangeBackend::currentContext() const {
    if (!platform_ || !alive_ || !alive_->load() || context_.workspaceId.isNull())
        return Result<WorkspaceContext>::failure(
            invalid("The selected workspace, authorization or storage context was invalidated."));
    return Result<WorkspaceContext>::success(context_);
}
Result<PlatformSnapshot> NativeChangeBackend::network(const TaskContext &t) {
    auto c = currentContext();
    if (!c)
        return Result<PlatformSnapshot>::failure(c.error());
    auto ready = t.check();
    if (!ready)
        return Result<PlatformSnapshot>::failure(ready.error());
    PlatformSnapshot s;
    s.startedAt = QDateTime::currentDateTimeUtc();
    s.capabilities.platform = platform_->descriptor();
    section(s.interfaces, platform_->interfaces(t.bounded(2000)));
    section(s.routes, platform_->routes(t.bounded(2000)));
    section(s.leases, platform_->leases(t.bounded(2000)));
    section(s.neighbors, platform_->neighbors(t.bounded(2000)));
    section(s.wifi, platform_->wifi(t.bounded(2000)));
    s.completedAt = QDateTime::currentDateTimeUtc();
    if (signature(s) != context_.environmentSignature || !currentContext())
        return Result<PlatformSnapshot>::failure(
            invalid("Fresh native network identity differs from the approved workspace."));
    return Result<PlatformSnapshot>::success(s);
}
Result<PlatformSnapshot> NativeChangeBackend::snapshot(const TaskContext &t) {
    auto c = currentContext();
    if (!c)
        return Result<PlatformSnapshot>::failure(c.error());
    auto s = readPlatformSnapshot(*platform_, t);
    if (signature(s) != context_.environmentSignature || !currentContext())
        return Result<PlatformSnapshot>::failure(
            invalid("Native observations no longer match this network."));
    return Result<PlatformSnapshot>::success(s);
}
Status NativeChangeBackend::listener(const PlatformSnapshot &scope, const TaskContext &t) {
    if (!publishing_ || !intent_)
        return success();
    auto s = scope;
    auto bounded = t.bounded(2000);
    auto sockets = platform_->sockets(bounded);
    section(s.sockets, std::move(sockets));
    auto inventory = buildServiceInventory(s);
    if (!inventory)
        return Status::failure(inventory.error());
    for (const auto &service : inventory.value().services)
        if (service.id == intent_->serviceId)
            return intent_->validateFor(service);
    return Status::failure(invalid("The selected listener or process changed before execution."));
}
Result<PublicationInputs>
NativeChangeBackend::publicationInputs(const QVector<RouterProfile> &profiles,
                                       const std::optional<PublicIpObservation> &publicIp,
                                       const TaskContext &t) {
    auto native = snapshot(t);
    if (!native)
        return Result<PublicationInputs>::failure(native.error());
    PublicationInputs in;
    in.snapshot = native.value();
    in.publicIp = publicIp;
    auto graph = TopologyBuilder::host(context_, in.snapshot);
    if (!graph)
        return Result<PublicationInputs>::failure(graph.error());
    auto linked = TopologyBuilder::routers(graph.value(), profiles);
    if (!linked)
        return Result<PublicationInputs>::failure(linked.error());
    QMap<QUuid, RouterRead> views;
    if (intent_ && intent_->scope == ServicePathScope::Internet)
        for (auto it = routers_.begin(); it != routers_.end(); ++it) {
            auto &e = it.value();
            std::unique_lock<std::timed_mutex> gate(*e.handle.gate, std::defer_lock);
            auto locked = lock(gate, t);
            if (!locked)
                return Result<PublicationInputs>::failure(locked.error());
            auto view = readRouter(e, t);
            if (!view)
                return Result<PublicationInputs>::failure(view.error());
            views.insert(it.key(), view.value());
            in.routers << view.value().facts;
            auto reservations = e.handle.adapter->read(e.call, "reservations", t);
            if (reservations)
                for (const auto &j : reservations.value().value("sections").toArray()) {
                    auto section = j.toObject(), o = section.value("options").toObject();
                    if (section.value("type") != "host")
                        continue;
                    QString mac = o.value("mac").isArray() ? (o.value("mac").toArray().isEmpty()
                                                                  ? QString{}
                                                                  : o.value("mac").toArray().at(0).toString())
                                                           : o.value("mac").toString();
                    static const QRegularExpression pattern("^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$");
                    if (!pattern.match(mac).hasMatch())
                        continue;
                    auto ip = IpAddress::parse(o.value("ip").toString());
                    if (!ip)
                        continue;
                    DhcpReservation r;
                    r.id =
                        QUuid::createUuidV5(e.call.profile.id, section.value("section").toString().toUtf8());
                    r.routerId = e.call.profile.id;
                    r.workspaceId = context_.workspaceId;
                    r.hardwareAddress = QByteArray::fromHex(mac.remove(':').toLatin1());
                    r.address = ip.value();
                    r.hostname = o.value("name").toString();
                    r.evidence = openWrtEvidence(e.call, "uci.dhcp.host");
                    if (r.validate())
                        in.reservations << r;
                }
        }
    auto related = attachRouterRelationships(graph.value(), in.routers);
    if (!related)
        return Result<PublicationInputs>::failure(related.error());
    in.graph = graph.value();
    if (intent_) {
        auto chain = traceRouterChain(in.graph, in.routers, intent_->firstRouterId);
        QString target = intent_->targetAddress;
        for (const auto &hop : chain.hops) {
            auto found = views.constFind(hop.routerId);
            if (found == views.cend())
                continue;
            auto mapping =
                openWrtMappingContext(hop, found->report, found->interfaces, found->firewall, target);
            if (mapping)
                in.mappings.insert(hop.routerId, mapping.value());
            if (hop.uplinks.size() == 1)
                target = hop.uplinks[0].address.address;
        }
    }
    return Result<PublicationInputs>::success(in);
}
Result<StepInspection> NativeChangeBackend::nativeInspection(const PreparedChangeStep &step,
                                                             const TaskContext &t) {
    auto scope = network(t);
    if (!scope)
        return Result<StepInspection>::failure(scope.error());
    auto change = hostFirewallChange(step.setting);
    if (!change)
        return Result<StepInspection>::failure(change.error());
    auto descriptor = platform_->descriptor();
    if (change.value().targetHost != descriptor.hostIdentity)
        return Result<StepInspection>::failure(invalid("Firewall request targets another host."));
    auto read = platform_->configuration(PlatformFeature::FirewallWrite,
                                         step.setting.ownerId.toString(QUuid::WithoutBraces), t);
    if (!read)
        return Result<StepInspection>::failure(read.error());
    auto *settings = std::get_if<FirewallSettings>(&read.value());
    if (!settings || settings->ownerId != step.setting.ownerId)
        return Result<StepInspection>::failure(
            invalid("Native firewall ownership marker does not match this publication."));
    StepInspection i;
    i.target = {step.setting.deviceId,
                "native",
                descriptor.hostIdentity,
                {},
                publicationDigest({{"host", descriptor.hostIdentity},
                                   {"implementation", descriptor.implementation},
                                   {"kind", int(descriptor.kind)}}),
                0,
                {}};
    i.target.pathRevision = context_.environmentSignature;
    i.actual = nativeFirewallState(*settings);
    PrivilegeBroker broker;
    auto rights = broker.review(change.value(), *platform_);
    i.rightsGranted = rights && rights.value().capability.canWrite;
    i.capabilityVerified = i.rightsGranted;
    i.connected = true;
    i.conflictFree = true;
    i.ownershipMatched = true;
    if (publishing_ && intent_) {
        auto fresh = listener(scope.value(), t);
        i.conflictFree = bool(fresh);
        if (!fresh)
            i.limitations << fresh.error().message;
        bool bound = false;
        QByteArray ownMac;
        for (const auto &n : *scope.value().interfaces.observations)
            if (n.value.id == intent_->interfaceId && n.value.hostId == step.setting.deviceId &&
                n.value.operational == true)
                for (const auto &a : n.value.addresses)
                    if (a.address && a.address->text() == intent_->targetAddress) {
                        bound = true;
                        ownMac = n.value.hardwareAddress;
                    }
        i.conflictFree &= bound && scope.value().neighbors.observations.has_value();
        if (scope.value().neighbors.observations)
            for (const auto &n : *scope.value().neighbors.observations)
                if (n.value.address && n.value.address->text() == intent_->targetAddress &&
                    !n.value.hardwareAddress.isEmpty() && n.value.hardwareAddress != ownMac)
                    i.conflictFree = false;
        i.limitations << "Conflict detection uses current native address and neighbor evidence; silent "
                         "duplicate addresses remain unverified.";
    }
    i.evidence = {
        observed(step.setting.deviceId, "Owned native firewall configuration readback", descriptor.name)};
    return Result<StepInspection>::success(i);
}
Result<StepInspection> NativeChangeBackend::routerInspection(const PreparedChangeStep &step,
                                                             const TaskContext &t) {
    auto scope = network(t);
    if (!scope)
        return Result<StepInspection>::failure(scope.error());
    auto fresh = listener(scope.value(), t);
    if (!fresh)
        return Result<StepInspection>::failure(fresh.error());
    auto found = routers_.find(step.setting.deviceId);
    if (found == routers_.end())
        return Result<StepInspection>::failure(
            invalid("The router is not linked and authorized in this execution context."));
    auto &e = found.value();
    std::unique_lock<std::timed_mutex> gate(*e.handle.gate, std::defer_lock);
    auto locked = lock(gate, t);
    if (!locked)
        return Result<StepInspection>::failure(locked.error());
    auto data = readRouter(e, t);
    if (!data)
        return Result<StepInspection>::failure(data.error());
    auto *open = dynamic_cast<OpenWrtAdapter *>(e.handle.adapter.get());
    auto state = open->managedSectionState(e.call, configName(step.setting.kind), step.nativeResourceId, t);
    if (!state)
        return Result<StepInspection>::failure(state.error());
    StepInspection i;
    i.target = data.value().target;
    i.actual = state.value();
    i.rightsGranted = data.value().report.authenticated && data.value().report.administrator;
    i.connected =
        e.call.session && e.call.session->expiresAt.msecsTo(QDateTime::currentDateTimeUtc()) <= -100000;
    i.capabilityVerified =
        routerWriteAvailable(data.value().report, capability(step.setting.kind), step.setting.deviceId);
    i.ownershipMatched =
        state.value().value("exists") == false || state.value() == step.before || state.value() == step.after;
    i.conflictFree = true;
    if (step.setting.operation == "create" && step.setting.kind == SettingKind::PortMapping) {
        auto filtered = data.value().firewall;
        QJsonArray sections;
        for (const auto &j : filtered.value("sections").toArray())
            if (j.toObject().value("section").toString() != step.nativeResourceId)
                sections << j;
        filtered.insert("sections", sections);
        auto context =
            openWrtMappingContext(data.value().facts, data.value().report, data.value().interfaces, filtered,
                                  step.setting.desired.value("targetAddress").toString());
        i.conflictFree =
            context && context.value().inventory.complete &&
            context.value().sourceZone == step.setting.desired.value("sourceZone").toString() &&
            context.value().destinationZone == step.setting.desired.value("destinationZone").toString();
        if (context)
            for (const auto &m : context.value().inventory.entries)
                if (m.enabled && int(m.spec.transport) == step.setting.desired.value("transport").toInt() &&
                    m.spec.externalPort == step.setting.desired.value("externalPort").toInt())
                    i.conflictFree = false;
    }
    if (step.setting.operation == "delete" && state.value().value("exists") == true) {
        auto expected = step.setting.desired.value("expectedDigest").toString().toLatin1();
        i.ownershipMatched = publicationDigest(state.value()) == expected &&
                             i.target.identity == step.setting.desired.value("targetIdentity").toString();
    }
    i.evidence = {openWrtEvidence(e.call, "Owned resource and route preflight")};
    i.limitations
        << "Router readback establishes configuration only; independent external ingress is unverified.";
    return Result<StepInspection>::success(i);
}
Result<StepInspection> NativeChangeBackend::inspect(const PreparedChangeStep &step, const TaskContext &t) {
    return step.setting.kind == SettingKind::HostFirewall ? nativeInspection(step, t)
                                                          : routerInspection(step, t);
}
Result<PreparedChangeStep> NativeChangeBackend::prepare(const PlannedSetting &s, const TaskContext &t) {
    auto valid = s.validate();
    if (!valid)
        return Result<PreparedChangeStep>::failure(valid.error());
    PreparedChangeStep p;
    p.setting = s;
    p.nativeResourceId = s.operation == "delete" ? s.desired.value("nativeResourceId").toString()
                         : s.kind == SettingKind::HostFirewall ? s.ownerId.toString(QUuid::WithoutBraces)
                                                               : "netraxis_" + s.id.toString(QUuid::Id128);
    if (s.kind == SettingKind::HostFirewall) {
        auto i = nativeInspection(p, t);
        if (!i)
            return Result<PreparedChangeStep>::failure(i.error());
        auto c = hostFirewallChange(s);
        if (!c)
            return Result<PreparedChangeStep>::failure(c.error());
        p.target = i.value().target;
        p.before = i.value().actual;
        p.after = nativeFirewallState(std::get<FirewallSettings>(c.value().value));
        p.evidence = i.value().evidence;
    } else {
        auto scope = network(t);
        if (!scope)
            return Result<PreparedChangeStep>::failure(scope.error());
        auto found = routers_.find(s.deviceId);
        if (found == routers_.end())
            return Result<PreparedChangeStep>::failure(invalid("Select a registered, authorized router."));
        auto &e = found.value();
        std::unique_lock<std::timed_mutex> gate(*e.handle.gate, std::defer_lock);
        auto locked = lock(gate, t);
        if (!locked)
            return Result<PreparedChangeStep>::failure(locked.error());
        auto data = readRouter(e, t);
        if (!data)
            return Result<PreparedChangeStep>::failure(data.error());
        auto *open = dynamic_cast<OpenWrtAdapter *>(e.handle.adapter.get());
        auto state = open->managedSectionState(e.call, configName(s.kind), p.nativeResourceId, t);
        if (!state)
            return Result<PreparedChangeStep>::failure(state.error());
        p.target = data.value().target;
        p.before = state.value();
        if (s.operation == "delete" && p.before.value("exists") == true) {
            if (p.target.identity != s.desired.value("targetIdentity").toString() ||
                publicationDigest(p.before) != s.desired.value("expectedDigest").toString().toLatin1())
                return Result<PreparedChangeStep>::failure(
                    invalid("The resource changed since its ownership receipt."));
            auto adopted = open->restoreManagedOwnership(e.call, configName(s.kind), p.nativeResourceId,
                                                         p.target.identity, publicationDigest(p.before), t);
            if (!adopted)
                return Result<PreparedChangeStep>::failure(adopted.error());
        }
        if (s.operation == "delete" && p.before.value("exists") == false &&
            s.desired.value("expectAbsent") == true) {
            p.after = p.before;
            p.evidence = {openWrtEvidence(e.call, "Owned resource already absent")};
        } else {
            auto preview = open->preview(e.call, schemaName(s), routerValues(s, p.nativeResourceId), t);
            if (!preview)
                return Result<PreparedChangeStep>::failure(preview.error());
            if (preview.value().section != p.nativeResourceId)
                return Result<PreparedChangeStep>::failure(
                    invalid("Adapter preview changed the planned resource identifier."));
            p.after = expectedRouterState(preview.value());
            p.evidence = {openWrtEvidence(e.call, "Owned configuration preview and readback")};
        }
    }
    if (s.operation == "create" && p.before.value("exists") != false)
        return Result<PreparedChangeStep>::failure(
            invalid("The reserved resource already exists; it will not be overwritten."));
    if (s.operation == "delete" && p.before.value("exists") == true &&
        publicationDigest(p.before) != s.desired.value("expectedDigest").toString().toLatin1())
        return Result<PreparedChangeStep>::failure(
            invalid("The owned resource was modified outside this publication."));
    auto checked = p.validate();
    return checked ? Result<PreparedChangeStep>::success(p)
                   : Result<PreparedChangeStep>::failure(checked.error());
}
Status NativeChangeBackend::apply(const PreparedChangeStep &p, const TaskContext &t) {
    auto current = inspect(p, t);
    if (!current)
        return Status::failure(current.error());
    if (current.value().target.toJson() != p.target.toJson() || current.value().actual != p.before ||
        !current.value().rightsGranted || !current.value().connected || !current.value().capabilityVerified ||
        !current.value().conflictFree || !current.value().ownershipMatched)
        return Status::failure(invalid("The last pre-mutation check failed; no mutation was submitted."));
    if (p.before == p.after && p.setting.operation == "delete" &&
        p.setting.desired.value("expectAbsent") == true)
        return success();
    if (p.setting.kind == SettingKind::HostFirewall) {
        auto desired = hostFirewallChange(p.setting);
        if (!desired)
            return Status::failure(desired.error());
        auto prepared = PlatformTransaction::prepare(*platform_, desired.value(), t);
        if (!prepared)
            return Status::failure(prepared.error());
        auto *before = std::get_if<FirewallSettings>(&prepared.value().restore.value);
        if (!before || nativeFirewallState(*before) != p.before)
            return Status::failure(invalid("Host firewall configuration changed before authorization."));
        auto approved = PlatformTransaction::authorize(prepared.value(), *platform_, true);
        if (!approved)
            return Status::failure(approved.error());
        auto execution = PlatformTransaction::execute(*platform_, approved.value(), t);
        return execution.outcome == PlatformChangeOutcome::Applied
                   ? success()
                   : Status::failure(execution.error.value_or(
                         invalid("Native apply or local restoration could not be verified.")));
    }
    auto found = routers_.find(p.setting.deviceId);
    if (found == routers_.end())
        return Status::failure(invalid("Router execution scope is unavailable."));
    auto &e = found.value();
    std::unique_lock<std::timed_mutex> gate(*e.handle.gate, std::defer_lock);
    auto locked = lock(gate, t);
    if (!locked)
        return locked;
    auto *open = dynamic_cast<OpenWrtAdapter *>(e.handle.adapter.get());
    if (!open)
        return Status::failure(
            {ErrorCode::Unsupported, "No verified adapter write dispatch.", false, "change_backend"});
    auto actual = open->managedSectionState(e.call, configName(p.setting.kind), p.nativeResourceId, t);
    if (!actual || actual.value() != p.before)
        return Status::failure(actual ? invalid("Router resource changed immediately before mutation.")
                                      : actual.error());
    if (p.setting.operation == "delete") {
        auto adopted = open->restoreManagedOwnership(e.call, configName(p.setting.kind), p.nativeResourceId,
                                                     p.target.identity, publicationDigest(p.before), t);
        if (!adopted)
            return adopted;
    }
    auto values = routerValues(p.setting, p.nativeResourceId);
    auto preview = open->preview(e.call, schemaName(p.setting), values, t);
    if (!preview)
        return Status::failure(preview.error());
    if (preview.value().section != p.nativeResourceId || expectedRouterState(preview.value()) != p.after)
        return Status::failure(invalid("A fresh adapter preview differs from the globally approved effect."));
    auto written =
        open->write(e.call, {preview.value().resource, schemaName(p.setting), values, preview.value().id}, t);
    return written ? success() : Status::failure(written.error());
}
Result<QVector<ManagedResourceObservation>> NativeChangeBackend::managedResources(const PublishedService &p,
                                                                                  const TaskContext &t) {
    QVector<ManagedResourceObservation> out;
    for (const auto &r : p.receipts) {
        if (r.removed)
            continue;
        PreparedChangeStep step;
        step.setting = r.setting;
        step.nativeResourceId = r.nativeResourceId;
        step.target.deviceId = r.setting.deviceId;
        step.after = {{"exists", true}};
        auto read = inspect(step, t);
        if (!read)
            return Result<QVector<ManagedResourceObservation>>::failure(read.error());
        if (read.value().evidence.isEmpty())
            return Result<QVector<ManagedResourceObservation>>::failure(
                invalid("No identity-bound ownership readback."));
        bool exists = read.value().actual.value("exists").toBool();
        ManagedResourceObservation o{r.setting.deviceId,
                                     r.nativeResourceId,
                                     read.value().target.identity,
                                     exists ? publicationDigest(read.value().actual) : QByteArray{},
                                     exists,
                                     read.value().evidence.first()};
        auto v = o.validate();
        if (!v)
            return Result<QVector<ManagedResourceObservation>>::failure(v.error());
        out << o;
    }
    return Result<QVector<ManagedResourceObservation>>::success(out);
}
} // namespace netraxis
