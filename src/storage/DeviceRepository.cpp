#include "CoreRepository.h"
#include "DeviceCodec.h"
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
namespace {
QString key(const QUuid &value) { return value.toString(QUuid::WithoutBraces); }
Error corruptDevice() {
    return {ErrorCode::CorruptData, "Stored LAN identity is inconsistent.", false, "device_repository"};
}
} // namespace
Result<QVector<LanDevice>> CoreRepository::linkedDeviceProfiles(const QUuid &workspace) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<LanDevice>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT d.payload FROM devices d JOIN workspace_device_links l ON l.device_id=d.id WHERE "
              "l.workspace_id=? ORDER BY d.id");
    q.addBindValue(key(workspace));
    if (!q.exec())
        return Result<QVector<LanDevice>>::failure(storageError("Read linked device profiles"));
    QVector<LanDevice> result;
    while (q.next()) {
        auto doc = QJsonDocument::fromJson(q.value(0).toByteArray());
        auto value = decodeDevice(doc.object());
        if (!doc.isObject() || !value)
            return Result<QVector<LanDevice>>::failure(corruptDevice());
        result.push_back(value.value());
    }
    return Result<QVector<LanDevice>>::success(result);
}
Result<QVector<LanDeviceRecord>> CoreRepository::lanDevices(const QUuid &workspace) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<LanDeviceRecord>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT d.payload,l.first_seen,l.last_seen,l.payload,l.identity_key FROM lan_devices l JOIN "
              "devices d ON d.id=l.device_id WHERE l.workspace_id=? ORDER BY l.last_seen DESC,l.device_id");
    q.addBindValue(key(workspace));
    if (!q.exec())
        return Result<QVector<LanDeviceRecord>>::failure(storageError("Read LAN device registry"));
    QVector<LanDeviceRecord> result;
    while (q.next()) {
        auto profile = decodeDevice(QJsonDocument::fromJson(q.value(0).toByteArray()).object());
        auto latest =
            LanDeviceObservation::fromJson(QJsonDocument::fromJson(q.value(3).toByteArray()).object());
        if (!profile || !latest || latest.value().workspaceId != workspace ||
            latest.value().deviceId != profile.value().id ||
            latest.value().identityKey != q.value(4).toString())
            return Result<QVector<LanDeviceRecord>>::failure(corruptDevice());
        LanDeviceRecord record{
            profile.value(), workspace, QDateTime::fromMSecsSinceEpoch(q.value(1).toLongLong(), Qt::UTC),
            QDateTime::fromMSecsSinceEpoch(q.value(2).toLongLong(), Qt::UTC), latest.value()};
        if (!record.firstSeen.isValid() || record.lastSeen < record.firstSeen)
            return Result<QVector<LanDeviceRecord>>::failure(corruptDevice());
        result.push_back(record);
    }
    return Result<QVector<LanDeviceRecord>>::success(result);
}
Result<LanDeviceRecord> CoreRepository::observeDevice(LanDeviceObservation observation,
                                                      const QUuid &preferred) {
    auto valid = observation.validate();
    if (!valid)
        return Result<LanDeviceRecord>::failure(valid.error());
    std::optional<LanDeviceRecord> output;
    auto saved = store_.savepoint([&]() -> Status {
        QUuid device;
        QDateTime first = observation.observedAt;
        {
            QSqlQuery q(store_.database());
            q.prepare("SELECT device_id,first_seen,last_seen FROM lan_devices WHERE workspace_id=? AND "
                      "identity_key=?");
            q.addBindValue(key(observation.workspaceId));
            q.addBindValue(observation.identityKey);
            if (!q.exec())
                return Status::failure(storageError("Find LAN identity"));
            if (q.next()) {
                device = QUuid(q.value(0).toString());
                first = QDateTime::fromMSecsSinceEpoch(q.value(1).toLongLong(), Qt::UTC);
                if (observation.observedAt.toMSecsSinceEpoch() < q.value(2).toLongLong())
                    return Status::failure({ErrorCode::Conflict,
                                            "A newer observation already exists for this device.", false,
                                            "device_repository"});
            }
        }
        if (!preferred.isNull()) {
            if (!device.isNull() && device != preferred)
                return Status::failure({ErrorCode::Conflict,
                                        "Multiple profiles refer to this hardware identity.", false,
                                        "device_repository"});
            device = preferred;
        }
        LanDevice profile;
        bool exists = false;
        if (!device.isNull()) {
            QSqlQuery q(store_.database());
            q.prepare("SELECT d.payload FROM devices d JOIN workspace_device_links l ON d.id=l.device_id "
                      "WHERE l.workspace_id=? AND d.id=?");
            q.addBindValue(key(observation.workspaceId));
            q.addBindValue(key(device));
            if (!q.exec() || !q.next())
                return Status::failure(corruptDevice());
            auto parsed = decodeDevice(QJsonDocument::fromJson(q.value(0).toByteArray()).object());
            if (!parsed)
                return Status::failure(parsed.error());
            profile = parsed.value();
            exists = true;
            if (profile.hardwareAddress != observation.hardwareAddress)
                return Status::failure(corruptDevice());
        }
        if (!exists) {
            device = QUuid::createUuid();
            profile = {device,
                       observation.workspaceId,
                       observation.localHost ? QString("This host")
                       : observation.hardwareAddress.isEmpty()
                           ? QString("Address ") + observation.addresses[0].address->text()
                           : QString("Device ") + QString::fromLatin1(observation.hardwareAddress.toHex(':')),
                       observation.hardwareAddress,
                       {}};
        }
        for (const auto &fact : observation.addresses)
            if (fact.address && !profile.addresses.contains(*fact.address) && profile.addresses.size() < 64)
                profile.addresses.push_back(*fact.address);
        auto stored = save(profile);
        if (!stored)
            return stored;
        stored = bindDevice(observation.workspaceId, device);
        if (!stored)
            return stored;
        observation.deviceId = device;
        auto payload = QJsonDocument(observation.toJson()).toJson(QJsonDocument::Compact);
        if (payload.size() > 131072)
            return Status::failure(corruptDevice());
        QSqlQuery q(store_.database());
        q.prepare("INSERT INTO lan_devices(workspace_id,device_id,identity_key,first_seen,last_seen,payload) "
                  "VALUES(?,?,?,?,?,?) ON CONFLICT(workspace_id,device_id) DO UPDATE SET "
                  "identity_key=excluded.identity_key,last_seen=excluded.last_seen,payload=excluded.payload");
        q.addBindValue(key(observation.workspaceId));
        q.addBindValue(key(device));
        q.addBindValue(observation.identityKey);
        q.addBindValue(first.toMSecsSinceEpoch());
        q.addBindValue(observation.observedAt.toMSecsSinceEpoch());
        q.addBindValue(QString::fromUtf8(payload));
        if (!q.exec())
            return Status::failure(storageError("Save LAN identity"));
        output =
            LanDeviceRecord{profile, observation.workspaceId, first, observation.observedAt, observation};
        return success();
    });
    return saved && output ? Result<LanDeviceRecord>::success(*output)
                           : Result<LanDeviceRecord>::failure(saved ? corruptDevice() : saved.error());
}
} // namespace netraxis
