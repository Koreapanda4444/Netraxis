#include "DhcpModels.h"
#include "Identity.h"
#include <QSet>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput,
            "DHCP leases and configured reservations require distinct, valid device-reported provenance.",
            false, "dhcp_models"};
}
QString uuid(const QUuid &id) { return id.toString(QUuid::WithoutBraces); }
bool validIp(const std::optional<IpAddress> &ip) {
    return ip && !ip->native().isNull() && !ip->native().isMulticast() && !ip->native().isLoopback();
}
} // namespace
Status ReportedDhcpLease::validate() const {
    if (routerId.isNull() || workspaceId.isNull() || !validIp(address) ||
        (!hardwareAddress.isEmpty() && !usableHardwareAddress(hardwareAddress)) ||
        (!hostname.isEmpty() && !validName(hostname)) ||
        (acquiredAt.isValid() && expiresAt.isValid() && acquiredAt > expiresAt) ||
        evidence.kind != EvidenceKind::DeviceReported || evidence.subjectId != routerId)
        return Status::failure(invalid());
    return evidence.validate();
}
QJsonObject ReportedDhcpLease::toJson() const {
    return {{"type", "lease"},
            {"router", uuid(routerId)},
            {"workspace", uuid(workspaceId)},
            {"hardware", QString::fromLatin1(hardwareAddress.toHex())},
            {"address", address ? address->text() : QString()},
            {"hostname", hostname},
            {"acquired", acquiredAt.toUTC().toString(Qt::ISODateWithMs)},
            {"expires", expiresAt.toUTC().toString(Qt::ISODateWithMs)},
            {"evidence", evidence.toJson()}};
}
Result<ReportedDhcpLease> ReportedDhcpLease::fromJson(const QJsonObject &o) {
    for (const auto *field :
         {"router", "workspace", "hardware", "address", "hostname", "acquired", "expires"})
        if (!o.value(field).isString())
            return Result<ReportedDhcpLease>::failure(invalid());
    for (const auto *field : {"acquired", "expires"}) {
        const auto text = o.value(field).toString();
        if (!text.isEmpty() &&
            (!text.endsWith('Z') || !QDateTime::fromString(text, Qt::ISODateWithMs).isValid()))
            return Result<ReportedDhcpLease>::failure(invalid());
    }
    if (o.value("type") != "lease")
        return Result<ReportedDhcpLease>::failure(invalid());
    auto ip = IpAddress::parse(o.value("address").toString());
    auto proof = Evidence::fromJson(o.value("evidence").toObject());
    if (!ip || !proof)
        return Result<ReportedDhcpLease>::failure(invalid());
    auto hex = o.value("hardware").toString().toLatin1();
    ReportedDhcpLease value{QUuid(o.value("router").toString()),
                            QUuid(o.value("workspace").toString()),
                            QByteArray::fromHex(hex),
                            ip.value(),
                            o.value("hostname").toString(),
                            QDateTime::fromString(o.value("acquired").toString(), Qt::ISODateWithMs),
                            QDateTime::fromString(o.value("expires").toString(), Qt::ISODateWithMs),
                            proof.value()};
    if (value.hardwareAddress.toHex() != hex)
        return Result<ReportedDhcpLease>::failure(invalid());
    auto valid = value.validate();
    return valid ? Result<ReportedDhcpLease>::success(value)
                 : Result<ReportedDhcpLease>::failure(valid.error());
}
Status DhcpReservation::validate() const {
    if (id.isNull() || routerId.isNull() || workspaceId.isNull() || !validIp(address) ||
        !usableHardwareAddress(hardwareAddress) || (!hostname.isEmpty() && !validName(hostname)) ||
        (evidence.kind != EvidenceKind::DeviceReported && evidence.kind != EvidenceKind::UserDefined) ||
        evidence.subjectId != routerId)
        return Status::failure(invalid());
    return evidence.validate();
}
QJsonObject DhcpReservation::toJson() const {
    return {{"type", "reservation"},
            {"id", uuid(id)},
            {"router", uuid(routerId)},
            {"workspace", uuid(workspaceId)},
            {"hardware", QString::fromLatin1(hardwareAddress.toHex())},
            {"address", address ? address->text() : QString()},
            {"hostname", hostname},
            {"enabled", enabled},
            {"evidence", evidence.toJson()}};
}
Result<DhcpReservation> DhcpReservation::fromJson(const QJsonObject &o) {
    for (const auto *field : {"id", "router", "workspace", "hardware", "address", "hostname"})
        if (!o.value(field).isString())
            return Result<DhcpReservation>::failure(invalid());
    if (o.value("type") != "reservation" || !o.value("enabled").isBool())
        return Result<DhcpReservation>::failure(invalid());
    auto ip = IpAddress::parse(o.value("address").toString());
    auto proof = Evidence::fromJson(o.value("evidence").toObject());
    if (!ip || !proof)
        return Result<DhcpReservation>::failure(invalid());
    auto hex = o.value("hardware").toString().toLatin1();
    DhcpReservation value{QUuid(o.value("id").toString()),
                          QUuid(o.value("router").toString()),
                          QUuid(o.value("workspace").toString()),
                          QByteArray::fromHex(hex),
                          ip.value(),
                          o.value("hostname").toString(),
                          o.value("enabled").toBool(),
                          proof.value()};
    if (value.hardwareAddress.toHex() != hex)
        return Result<DhcpReservation>::failure(invalid());
    auto valid = value.validate();
    return valid ? Result<DhcpReservation>::success(value) : Result<DhcpReservation>::failure(valid.error());
}
Status validateReservations(const QVector<DhcpReservation> &values, const QUuid &router,
                            const QUuid &workspace) {
    if (router.isNull() || workspace.isNull() || values.size() > 1024)
        return Status::failure(invalid());
    QSet<QString> addresses, hardware;
    QSet<QUuid> ids;
    for (const auto &value : values) {
        auto valid = value.validate();
        if (!valid)
            return valid;
        if (value.routerId != router || value.workspaceId != workspace || ids.contains(value.id))
            return Status::failure(invalid());
        ids.insert(value.id);
        if (!value.enabled)
            continue;
        auto ip = unscopedAddress(*value.address);
        auto mac = QString::fromLatin1(value.hardwareAddress.toHex());
        if (addresses.contains(ip) || hardware.contains(mac))
            return Status::failure(invalid());
        addresses.insert(ip);
        hardware.insert(mac);
    }
    return success();
}
} // namespace netraxis
