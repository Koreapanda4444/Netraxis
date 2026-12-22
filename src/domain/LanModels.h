#pragma once
#include "Evidence.h"
#include "DeviceModels.h"
namespace netraxis {
enum class DevicePresence { Unknown, Observed, Reachable, NoReply };
enum class DeviceEvidenceKind { Neighbor, LocalDhcp, RouterDhcp, LocalInterface, EchoReply };
struct LanAddressFact {
    std::optional<IpAddress> address;
    DeviceEvidenceKind kind = DeviceEvidenceKind::Neighbor;
    QString nativeState;
    Evidence evidence;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<LanAddressFact> fromJson(const QJsonObject &object);
};
struct LanDeviceObservation {
    QUuid deviceId, workspaceId, interfaceId;
    QString nativeInterfaceId, identityKey;
    QByteArray hardwareAddress;
    QVector<LanAddressFact> addresses;
    DevicePresence presence = DevicePresence::Unknown;
    QDateTime observedAt;
    bool localHost = false, identityConflict = false;
    QStringList notes;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<LanDeviceObservation> fromJson(const QJsonObject &object);
};
struct LanDeviceRecord {
    LanDevice profile;
    QUuid workspaceId;
    QDateTime firstSeen, lastSeen;
    LanDeviceObservation latest;
};
enum class DeviceCategory { Unknown, Computer, Phone, Nas, Printer, Server, Router, IoT, Other };
struct DevicePreferences {
    QUuid deviceId;
    QString alias;
    DeviceCategory category = DeviceCategory::Unknown;
    bool favorite = false;
    Status validate() const;
};
QString deviceCategoryName(DeviceCategory category);
bool usableHardwareAddress(const QByteArray &value);
QString unscopedAddress(const IpAddress &address);
QString devicePresenceName(DevicePresence presence);
DevicePresence currentDevicePresence(const LanDeviceObservation &device,
                                     const QDateTime &now = QDateTime::currentDateTimeUtc());
} // namespace netraxis
