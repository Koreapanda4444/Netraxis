#include "WorkspaceFingerprint.h"
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
#include <algorithm>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Network recognition evidence is invalid.", false,
            "workspace_fingerprint"};
}
} // namespace
QString networkSignalName(NetworkSignalKind kind) {
    switch (kind) {
    case NetworkSignalKind::Ssid:
        return "SSID";
    case NetworkSignalKind::Bssid:
        return "BSSID";
    case NetworkSignalKind::GatewayMac:
        return "Gateway MAC";
    case NetworkSignalKind::GatewayAddress:
        return "Gateway IP";
    case NetworkSignalKind::DhcpServer:
        return "DHCP server";
    case NetworkSignalKind::Subnet:
        return "Subnet";
    }
    return "Unknown";
}
Status NetworkSignal::validate() const {
    if (int(kind) < 0 || int(kind) > int(NetworkSignalKind::Subnet) || value.isEmpty() ||
        value.size() > 256 || source.isEmpty() || source.size() > 256 || !observedAt.isValid())
        return Status::failure(invalid());
    if (kind == NetworkSignalKind::Ssid || kind == NetworkSignalKind::Bssid ||
        kind == NetworkSignalKind::GatewayMac) {
        auto bytes = QByteArray::fromHex(value.toLatin1());
        if (bytes.toHex() != value.toLatin1())
            return Status::failure(invalid());
        if (kind == NetworkSignalKind::Ssid) {
            if (bytes.isEmpty() || bytes.size() > 32)
                return Status::failure(invalid());
        } else if (bytes.size() != 6 || (quint8(bytes[0]) & 1) || bytes == QByteArray(6, '\0'))
            return Status::failure(invalid());
    } else if (kind == NetworkSignalKind::Subnet) {
        auto subnet = IpSubnet::parse(value);
        if (!subnet || subnet.value().text() != value)
            return Status::failure(invalid());
    } else {
        auto ip = IpAddress::parse(value);
        if (!ip || ip.value().text() != value || ip.value().native().isNull() ||
            ip.value().native().isMulticast() || ip.value().native().isLoopback() || value.contains('%'))
            return Status::failure(invalid());
    }
    return success();
}
Status NetworkFingerprint::validate() const {
    if (hostIdentity.isEmpty() || hostIdentity.size() > 256 || nativeInterfaceId.isEmpty() ||
        nativeInterfaceId.size() > 1024 || interfaceId.isNull() || !observedAt.isValid() ||
        factors.isEmpty() || factors.size() > 128)
        return Status::failure(invalid());
    QSet<QString> seen;
    for (const auto &signal : factors) {
        auto valid = signal.validate();
        if (!valid)
            return valid;
        auto key = QString::number(int(signal.kind)) + ":" + signal.value;
        if (seen.contains(key) || qAbs(signal.observedAt.msecsTo(observedAt)) > 10000)
            return Status::failure(invalid());
        seen.insert(key);
    }
    return success();
}
QByteArray NetworkFingerprint::digest() const {
    QStringList values;
    for (const auto &signal : factors)
        values.push_back(QString::number(int(signal.kind)) + ":" + signal.value);
    values.sort();
    QJsonArray array;
    for (const auto &value : values)
        array.append(value);
    return QCryptographicHash::hash(
               QJsonDocument(QJsonObject{{"version", 1}, {"factors", array}}).toJson(QJsonDocument::Compact),
               QCryptographicHash::Sha256)
        .toHex();
}
QJsonObject NetworkFingerprint::toJson() const {
    QJsonArray values;
    for (const auto &signal : factors)
        values.append(QJsonObject{{"kind", int(signal.kind)},
                                  {"value", signal.value},
                                  {"source", signal.source},
                                  {"at", signal.observedAt.toUTC().toString(Qt::ISODateWithMs)}});
    return {{"version", 1},
            {"host", hostIdentity},
            {"interface", nativeInterfaceId},
            {"interfaceId", interfaceId.toString(QUuid::WithoutBraces)},
            {"at", observedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"complete", complete},
            {"factors", values}};
}
Result<NetworkFingerprint> NetworkFingerprint::fromJson(const QJsonObject &o) {
    if (o.value("version").toInt() != 1 || !o.value("complete").isBool() || !o.value("factors").isArray())
        return Result<NetworkFingerprint>::failure(invalid());
    NetworkFingerprint value;
    value.hostIdentity = o.value("host").toString();
    value.nativeInterfaceId = o.value("interface").toString();
    value.interfaceId = QUuid(o.value("interfaceId").toString());
    value.observedAt = QDateTime::fromString(o.value("at").toString(), Qt::ISODateWithMs);
    value.complete = o.value("complete").toBool();
    for (const auto &entry : o.value("factors").toArray()) {
        if (!entry.isObject())
            return Result<NetworkFingerprint>::failure(invalid());
        auto signal = entry.toObject();
        value.factors.push_back({static_cast<NetworkSignalKind>(signal.value("kind").toInt(-1)),
                                 signal.value("value").toString(), signal.value("source").toString(),
                                 QDateTime::fromString(signal.value("at").toString(), Qt::ISODateWithMs)});
    }
    auto valid = value.validate();
    return valid ? Result<NetworkFingerprint>::success(value)
                 : Result<NetworkFingerprint>::failure(valid.error());
}
} // namespace netraxis
