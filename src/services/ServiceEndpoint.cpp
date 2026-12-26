#include "ServiceEndpoint.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Invalid listening service endpoint or provenance.", false, "services"};
}
} // namespace
Status ServiceEndpoint::validate() const {
    auto ip = IpAddress::parse(address);
    if (id.isNull() || hostId.isNull() || !ip || ip.value().text() != address || port == 0 ||
        int(transport) < 0 || int(transport) > 1 || int(binding) < 0 || int(binding) > 2 ||
        executable.size() > 4096 || executable.contains(QChar::Null) || !evidence.validate() ||
        evidence.kind != EvidenceKind::Observed || (!processVisible && !executable.isEmpty()))
        return Status::failure(invalid());
    const auto &native = ip.value().native();
    bool wildcard =
        native == QHostAddress(QHostAddress::AnyIPv4) || native == QHostAddress(QHostAddress::AnyIPv6);
    if ((binding == ListenerBinding::Wildcard) != wildcard ||
        (binding == ListenerBinding::Loopback) != native.isLoopback() || native.isMulticast() ||
        (ipv6Only.has_value() && ip.value().isV4()))
        return Status::failure(invalid());
    return success();
}
QJsonObject ServiceEndpoint::toJson() const {
    QJsonObject o{
        {"id", id.toString()},          {"host", hostId.toString()}, {"pid", QString::number(processId)},
        {"executable", executable},     {"address", address},        {"port", port},
        {"transport", int(transport)},  {"binding", int(binding)},   {"processVisible", processVisible},
        {"evidence", evidence.toJson()}};
    if (ipv6Only)
        o.insert("ipv6Only", *ipv6Only);
    return o;
}
Result<ServiceEndpoint> ServiceEndpoint::fromJson(const QJsonObject &o) {
    ServiceEndpoint e;
    e.id = QUuid(o.value("id").toString());
    e.hostId = QUuid(o.value("host").toString());
    bool ok = false;
    e.processId = o.value("pid").toString().toULongLong(&ok);
    e.executable = o.value("executable").toString();
    e.address = o.value("address").toString();
    auto port = o.value("port").toInt(-1);
    if (!ok || port < 1 || port > 65535 || !o.value("processVisible").isBool() ||
        !o.value("transport").isDouble() ||
        o.value("transport").toDouble() != o.value("transport").toInt(-1) || !o.value("binding").isDouble() ||
        o.value("binding").toDouble() != o.value("binding").toInt(-1) ||
        (!o.value("ipv6Only").isUndefined() && !o.value("ipv6Only").isBool()))
        return Result<ServiceEndpoint>::failure(invalid());
    e.port = quint16(port);
    e.transport = Transport(o.value("transport").toInt());
    e.binding = ListenerBinding(o.value("binding").toInt());
    e.processVisible = o.value("processVisible").toBool();
    if (o.contains("ipv6Only"))
        e.ipv6Only = o.value("ipv6Only").toBool();
    auto proof = Evidence::fromJson(o.value("evidence").toObject());
    if (!proof)
        return Result<ServiceEndpoint>::failure(proof.error());
    e.evidence = proof.value();
    auto v = e.validate();
    return v ? Result<ServiceEndpoint>::success(e) : Result<ServiceEndpoint>::failure(v.error());
}
Status ListeningService::validate() const {
    if (id.isNull() || hostId.isNull() || name.isEmpty() || name.size() > 1024 ||
        name.contains(QChar::Null) || listeners.isEmpty() || listeners.size() > 256 ||
        limitations.size() > 64)
        return Status::failure(invalid());
    QSet<QUuid> ids;
    for (const auto &e : listeners)
        if (!e.validate() || e.hostId != hostId || ids.contains(e.id))
            return Status::failure(invalid());
        else
            ids << e.id;
    for (const auto &s : limitations)
        if (s.size() > 2048)
            return Status::failure(invalid());
    return success();
}
QJsonObject ListeningService::toJson() const {
    QJsonArray a, l;
    for (const auto &e : listeners)
        a << e.toJson();
    for (const auto &s : limitations)
        l << s;
    return {{"id", id.toString()},
            {"host", hostId.toString()},
            {"name", name},
            {"listeners", a},
            {"limitations", l}};
}
Result<ListeningService> ListeningService::fromJson(const QJsonObject &o) {
    ListeningService s;
    s.id = QUuid(o.value("id").toString());
    s.hostId = QUuid(o.value("host").toString());
    s.name = o.value("name").toString();
    if (!o.value("listeners").isArray() || o.value("listeners").toArray().size() > 256 ||
        !o.value("limitations").isArray() || o.value("limitations").toArray().size() > 64)
        return Result<ListeningService>::failure(invalid());
    for (const auto &j : o.value("listeners").toArray()) {
        auto e = ServiceEndpoint::fromJson(j.toObject());
        if (!e)
            return Result<ListeningService>::failure(e.error());
        s.listeners << e.value();
    }
    for (const auto &l : o.value("limitations").toArray()) {
        if (!l.isString())
            return Result<ListeningService>::failure(invalid());
        s.limitations << l.toString();
    }
    auto v = s.validate();
    return v ? Result<ListeningService>::success(s) : Result<ListeningService>::failure(v.error());
}
} // namespace netraxis
