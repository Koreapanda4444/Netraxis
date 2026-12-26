#include "PublishIntent.h"
#include <QJsonArray>
#include <QRegularExpression>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput,
            "Publication needs a current workspace, fresh listener, concrete local address, port, protocol "
            "and explicit peer scope.",
            false, "publish"};
}
} // namespace
Status ServicePublishIntent::validate() const {
    static const QRegularExpression signature("^[0-9a-f]{64}$");
    auto ip = IpAddress::parse(targetAddress);
    if (id.isNull() || serviceId.isNull() || endpointId.isNull() || interfaceId.isNull() ||
        context.workspaceId.isNull() || context.generation == 0 ||
        !signature.match(QString::fromLatin1(context.environmentSignature)).hasMatch() || !ip ||
        ip.value().text() != targetAddress || ip.value().native().isNull() ||
        ip.value().native().isMulticast() || ip.value().native().isLoopback() || !externalPort ||
        int(transport) < 0 || int(transport) > 1 || int(scope) < 1 || int(scope) > 2 ||
        allowedPeers.isEmpty() || allowedPeers.size() > 64)
        return Status::failure(invalid());
    for (const auto &p : allowedPeers)
        if (p.network().isV4() != ip.value().isV4())
            return Status::failure(invalid());
    if (scope == ServicePathScope::Internet && ip.value().isV4() && firstRouterId.isNull())
        return Status::failure(invalid());
    return success();
}
Status ServicePublishIntent::validateFor(const ListeningService &s) const {
    auto v = validate();
    if (!v)
        return v;
    if (!s.validate() || s.id != serviceId)
        return Status::failure(invalid());
    for (const auto &e : s.listeners)
        if (e.id == endpointId && e.fresh() && e.transport == transport &&
            e.binding != ListenerBinding::Loopback) {
            auto ip = IpAddress::parse(targetAddress).value(), bound = IpAddress::parse(e.address).value();
            if (ip.isV4() == bound.isV4() &&
                (e.binding == ListenerBinding::Wildcard || targetAddress == e.address) &&
                (scope != ServicePathScope::Lan || externalPort == e.port))
                return success();
        }
    return Status::failure(invalid());
}
QJsonObject ServicePublishIntent::toJson() const {
    QJsonArray peers;
    for (const auto &p : allowedPeers)
        peers << p.text();
    return {{"id", id.toString()},
            {"service", serviceId.toString()},
            {"endpoint", endpointId.toString()},
            {"interface", interfaceId.toString()},
            {"firstRouter", firstRouterId.toString()},
            {"workspace", context.workspaceId.toString()},
            {"environment", QString::fromLatin1(context.environmentSignature)},
            {"generation", QString::number(context.generation)},
            {"target", targetAddress},
            {"externalPort", externalPort},
            {"transport", int(transport)},
            {"scope", int(scope)},
            {"peers", peers}};
}
Result<ServicePublishIntent> ServicePublishIntent::fromJson(const QJsonObject &o) {
    ServicePublishIntent i;
    i.id = QUuid(o.value("id").toString());
    i.serviceId = QUuid(o.value("service").toString());
    i.endpointId = QUuid(o.value("endpoint").toString());
    i.interfaceId = QUuid(o.value("interface").toString());
    i.firstRouterId = QUuid(o.value("firstRouter").toString());
    i.context.workspaceId = QUuid(o.value("workspace").toString());
    i.context.environmentSignature = o.value("environment").toString().toLatin1();
    bool ok = false;
    i.context.generation = o.value("generation").toString().toULongLong(&ok);
    i.targetAddress = o.value("target").toString();
    int port = o.value("externalPort").toInt(-1);
    if (!ok || port < 1 || port > 65535 || !o.value("peers").isArray() ||
        o.value("peers").toArray().size() > 64 || !o.value("transport").isDouble() ||
        o.value("transport").toDouble() != o.value("transport").toInt(-1) || !o.value("scope").isDouble() ||
        o.value("scope").toDouble() != o.value("scope").toInt(-1))
        return Result<ServicePublishIntent>::failure(invalid());
    i.externalPort = quint16(port);
    i.transport = Transport(o.value("transport").toInt(-1));
    i.scope = ServicePathScope(o.value("scope").toInt(-1));
    for (const auto &p : o.value("peers").toArray()) {
        auto subnet = IpSubnet::parse(p.toString());
        if (!subnet)
            return Result<ServicePublishIntent>::failure(subnet.error());
        i.allowedPeers << subnet.value();
    }
    auto v = i.validate();
    return v ? Result<ServicePublishIntent>::success(i) : Result<ServicePublishIntent>::failure(v.error());
}
} // namespace netraxis
