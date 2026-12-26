#include "PublicationPlan.h"
#include <QJsonDocument>
#include <QJsonArray>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput, "Invalid publication setting or target binding.", false, "publish_plan"};
}
} // namespace
Status PlannedSetting::validate() const {
    if (id.isNull() || ownerId.isNull() || deviceId.isNull() || int(kind) < 0 || int(kind) > 3 ||
        (operation != "create" && operation != "delete") || description.isEmpty() ||
        description.size() > 2048 || risks.size() > 64 ||
        QJsonDocument(desired).toJson(QJsonDocument::Compact).size() > 65536)
        return Status::failure(invalid());
    for (const auto &r : risks)
        if (r.size() > 2048)
            return Status::failure(invalid());
    return success();
}
QJsonObject PlannedSetting::toJson() const {
    QJsonArray r;
    for (const auto &s : risks)
        r << s;
    return {{"id", id.toString()},
            {"owner", ownerId.toString()},
            {"device", deviceId.toString()},
            {"kind", int(kind)},
            {"operation", operation},
            {"description", description},
            {"desired", desired},
            {"risks", r},
            {"reversible", reversible}};
}
Result<PlannedSetting> PlannedSetting::fromJson(const QJsonObject &o) {
    PlannedSetting s;
    s.id = QUuid(o.value("id").toString());
    s.ownerId = QUuid(o.value("owner").toString());
    s.deviceId = QUuid(o.value("device").toString());
    s.kind = SettingKind(o.value("kind").toInt(-1));
    s.operation = o.value("operation").toString();
    s.description = o.value("description").toString();
    s.desired = o.value("desired").toObject();
    if (!o.value("reversible").isBool() || !o.value("risks").isArray() ||
        o.value("risks").toArray().size() > 64)
        return Result<PlannedSetting>::failure(invalid());
    s.reversible = o.value("reversible").toBool();
    for (const auto &r : o.value("risks").toArray()) {
        if (!r.isString())
            return Result<PlannedSetting>::failure(invalid());
        s.risks << r.toString();
    }
    auto v = s.validate();
    return v ? Result<PlannedSetting>::success(s) : Result<PlannedSetting>::failure(v.error());
}
Result<PlannedSetting> planHostFirewall(const ServicePublishIntent &i, const ListeningService &s,
                                        const PlatformSnapshot &snapshot) {
    auto valid = i.validateFor(s);
    if (!valid)
        return Result<PlannedSetting>::failure(valid.error());
    bool assigned = false;
    if (snapshot.interfaces.observations)
        for (const auto &nic : *snapshot.interfaces.observations)
            if (nic.value.id == i.interfaceId && nic.value.hostId == s.hostId &&
                nic.value.operational == true && nic.evidence.freshness() == Freshness::Fresh)
                for (const auto &a : nic.value.addresses)
                    if (a.address && a.address->text() == i.targetAddress)
                        assigned = true;
    if (!assigned || snapshot.capabilities.platform.hostIdentity.isEmpty())
        return Result<PlannedSetting>::failure(invalid());
    quint16 port = 0;
    for (const auto &e : s.listeners)
        if (e.id == i.endpointId)
            port = e.port;
    PlannedSetting setting;
    setting.id = QUuid::createUuid();
    setting.ownerId = i.id;
    setting.deviceId = s.hostId;
    setting.kind = SettingKind::HostFirewall;
    setting.description = "Create owned inbound " + QString(i.transport == Transport::Tcp ? "TCP " : "UDP ") +
                          QString::number(port) + " rule on this host for the explicitly listed peers.";
    QJsonArray peers;
    for (const auto &p : i.allowedPeers)
        peers << p.text();
    setting.desired = {{"host", snapshot.capabilities.platform.hostIdentity},
                       {"rule", QUuid::createUuid().toString()},
                       {"name", "Netraxis " + i.id.toString(QUuid::WithoutBraces)},
                       {"port", port},
                       {"transport", int(i.transport)},
                       {"peers", peers}};
    setting.risks = {
        "Administrator authorization may be required; no automatic elevation.",
        "The native rule matches this port across host interfaces; it is not application-specific. Effective "
        "policy and external ingress need separate verification."};
    auto change = hostFirewallChange(setting);
    return change ? Result<PlannedSetting>::success(setting)
                  : Result<PlannedSetting>::failure(change.error());
}
Result<PlatformChange> hostFirewallChange(const PlannedSetting &s) {
    auto v = s.validate();
    if (!v || s.kind != SettingKind::HostFirewall)
        return Result<PlatformChange>::failure(invalid());
    const auto &o = s.desired;
    FirewallRule rule;
    rule.id = QUuid(o.value("rule").toString());
    rule.ownerId = s.ownerId;
    rule.name = o.value("name").toString();
    int port = o.value("port").toInt(-1), proto = o.value("transport").toInt(-1);
    if (port < 1 || port > 65535 || proto < 0 || proto > 1 || !o.value("peers").isArray() ||
        o.value("peers").toArray().size() > 64)
        return Result<PlatformChange>::failure(invalid());
    rule.transport = Transport(proto);
    rule.ports = {quint16(port)};
    for (const auto &p : o.value("peers").toArray()) {
        auto peer = IpSubnet::parse(p.toString());
        if (!peer)
            return Result<PlatformChange>::failure(peer.error());
        rule.peers << peer.value();
    }
    if (rule.peers.isEmpty() || !rule.validate())
        return Result<PlatformChange>::failure(invalid());
    FirewallSettings settings{s.ownerId.toString(QUuid::WithoutBraces), s.ownerId, {}};
    if (s.operation == "create")
        settings.rules = {rule};
    PlatformChange c{s.id, o.value("host").toString(), settings};
    auto valid = c.validate();
    return valid ? Result<PlatformChange>::success(c) : Result<PlatformChange>::failure(valid.error());
}
} // namespace netraxis
