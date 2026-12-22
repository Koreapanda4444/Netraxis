#include "LanModels.h"
#include <QJsonArray>
#include "Identity.h"
namespace netraxis {
namespace {
Error invalid() { return {ErrorCode::CorruptData, "LAN observation data is invalid.", false, "lan_models"}; }
} // namespace
bool usableHardwareAddress(const QByteArray &value) {
    return value.size() >= 6 && value.size() <= 32 && !(quint8(value[0]) & 1) &&
           value != QByteArray(value.size(), '\0');
}
QString unscopedAddress(const IpAddress &address) {
    auto raw = address.native();
    raw.setScopeId({});
    return raw.toString();
}
QString devicePresenceName(DevicePresence presence) {
    switch (presence) {
    case DevicePresence::Unknown:
        return "Unknown";
    case DevicePresence::Observed:
        return "Observed";
    case DevicePresence::Reachable:
        return "Reachable";
    case DevicePresence::NoReply:
        return "No reply";
    }
    return "Unknown";
}
DevicePresence currentDevicePresence(const LanDeviceObservation &device, const QDateTime &now) {
    const auto age = device.observedAt.msecsTo(now);
    if (device.identityConflict || !device.observedAt.isValid() || !now.isValid() || age < 0 || age >= 30000)
        return DevicePresence::Unknown;
    if (device.presence != DevicePresence::Reachable)
        return device.presence;
    for (const auto &fact : device.addresses)
        if (!fact.evidence.errorCode && fact.evidence.freshness(now) == Freshness::Fresh &&
            (fact.kind == DeviceEvidenceKind::EchoReply ||
             (fact.kind == DeviceEvidenceKind::Neighbor &&
              fact.nativeState.compare("reachable", Qt::CaseInsensitive) == 0)))
            return DevicePresence::Reachable;
    return DevicePresence::Observed;
}
Status LanAddressFact::validate() const {
    if (!address || address->native().isNull() || address->native().isMulticast() ||
        address->native().isLoopback() || int(kind) < 0 || int(kind) > int(DeviceEvidenceKind::EchoReply) ||
        nativeState.size() > 256)
        return Status::failure(invalid());
    return evidence.validate();
}
QJsonObject LanAddressFact::toJson() const {
    return {{"address", address ? address->text() : QString()},
            {"kind", int(kind)},
            {"state", nativeState},
            {"evidence", evidence.toJson()}};
}
Result<LanAddressFact> LanAddressFact::fromJson(const QJsonObject &o) {
    auto ip = IpAddress::parse(o.value("address").toString());
    auto evidence = Evidence::fromJson(o.value("evidence").toObject());
    if (!ip || !evidence)
        return Result<LanAddressFact>::failure(invalid());
    LanAddressFact value{ip.value(), static_cast<DeviceEvidenceKind>(o.value("kind").toInt(-1)),
                         o.value("state").toString(), evidence.value()};
    auto valid = value.validate();
    return valid ? Result<LanAddressFact>::success(value) : Result<LanAddressFact>::failure(valid.error());
}
Status LanDeviceObservation::validate() const {
    if (workspaceId.isNull() || interfaceId.isNull() || nativeInterfaceId.isEmpty() ||
        nativeInterfaceId.size() > 1024 || identityKey.isEmpty() || identityKey.size() > 512 ||
        (!hardwareAddress.isEmpty() && !usableHardwareAddress(hardwareAddress)) || addresses.isEmpty() ||
        addresses.size() > 64 || int(presence) < 0 || int(presence) > int(DevicePresence::NoReply) ||
        !observedAt.isValid() || notes.size() > 32)
        return Status::failure(invalid());
    if (!hardwareAddress.isEmpty() && identityKey != "mac/" + QString::fromLatin1(hardwareAddress.toHex()))
        return Status::failure(invalid());
    if (hardwareAddress.isEmpty()) {
        for (const auto &fact : addresses)
            if (!fact.address ||
                identityKey != "ip/" + nativeInterfaceId + "/" + unscopedAddress(*fact.address))
                return Status::failure(invalid());
    }
    for (const auto &fact : addresses) {
        auto valid = fact.validate();
        if (!valid)
            return valid;
    }
    for (const auto &note : notes)
        if (note.size() > 1024)
            return Status::failure(invalid());
    return success();
}
QJsonObject LanDeviceObservation::toJson() const {
    QJsonArray facts, reasons;
    for (const auto &fact : addresses)
        facts.append(fact.toJson());
    for (const auto &note : notes)
        reasons.append(note);
    return {{"version", 1},
            {"id", deviceId.toString(QUuid::WithoutBraces)},
            {"workspace", workspaceId.toString(QUuid::WithoutBraces)},
            {"interface", interfaceId.toString(QUuid::WithoutBraces)},
            {"native", nativeInterfaceId},
            {"identity", identityKey},
            {"hardware", QString::fromLatin1(hardwareAddress.toHex())},
            {"addresses", facts},
            {"presence", int(presence)},
            {"at", observedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"local", localHost},
            {"conflict", identityConflict},
            {"notes", reasons}};
}
Result<LanDeviceObservation> LanDeviceObservation::fromJson(const QJsonObject &o) {
    if (o.value("version").toInt() != 1 || !o.value("addresses").isArray() || !o.value("local").isBool() ||
        !o.value("conflict").isBool() || !o.value("notes").isArray())
        return Result<LanDeviceObservation>::failure(invalid());
    LanDeviceObservation value;
    value.deviceId = QUuid(o.value("id").toString());
    value.workspaceId = QUuid(o.value("workspace").toString());
    value.interfaceId = QUuid(o.value("interface").toString());
    value.nativeInterfaceId = o.value("native").toString();
    value.identityKey = o.value("identity").toString();
    auto text = o.value("hardware").toString().toLatin1();
    value.hardwareAddress = QByteArray::fromHex(text);
    if (value.hardwareAddress.toHex() != text)
        return Result<LanDeviceObservation>::failure(invalid());
    value.presence = static_cast<DevicePresence>(o.value("presence").toInt(-1));
    value.observedAt = QDateTime::fromString(o.value("at").toString(), Qt::ISODateWithMs);
    value.localHost = o.value("local").toBool();
    value.identityConflict = o.value("conflict").toBool();
    for (const auto &item : o.value("addresses").toArray()) {
        auto fact = LanAddressFact::fromJson(item.toObject());
        if (!fact)
            return Result<LanDeviceObservation>::failure(fact.error());
        value.addresses.push_back(fact.value());
    }
    for (const auto &note : o.value("notes").toArray()) {
        if (!note.isString())
            return Result<LanDeviceObservation>::failure(invalid());
        value.notes.push_back(note.toString());
    }
    auto valid = value.validate();
    return valid ? Result<LanDeviceObservation>::success(value)
                 : Result<LanDeviceObservation>::failure(valid.error());
}
Status DevicePreferences::validate() const {
    return deviceId.isNull() || alias.size() > 256 || (!alias.isEmpty() && !validName(alias)) ||
                   int(category) < 0 || int(category) > int(DeviceCategory::Other)
               ? Status::failure(invalid())
               : success();
}
QString deviceCategoryName(DeviceCategory category) {
    switch (category) {
    case DeviceCategory::Unknown:
        return "Unknown";
    case DeviceCategory::Computer:
        return "Computer";
    case DeviceCategory::Phone:
        return "Phone / tablet";
    case DeviceCategory::Nas:
        return "NAS";
    case DeviceCategory::Printer:
        return "Printer";
    case DeviceCategory::Server:
        return "Server";
    case DeviceCategory::Router:
        return "Router";
    case DeviceCategory::IoT:
        return "IoT";
    case DeviceCategory::Other:
        return "Other";
    }
    return "Unknown";
}
} // namespace netraxis
