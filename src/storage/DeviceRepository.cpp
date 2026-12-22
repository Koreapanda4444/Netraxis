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
        QByteArray previousPayload;
        QDateTime first = observation.observedAt;
        {
            QSqlQuery q(store_.database());
            q.prepare(
                "SELECT device_id,first_seen,last_seen,payload FROM lan_devices WHERE workspace_id=? AND "
                "identity_key=?");
            q.addBindValue(key(observation.workspaceId));
            q.addBindValue(observation.identityKey);
            if (!q.exec())
                return Status::failure(storageError("Find LAN identity"));
            if (q.next()) {
                device = QUuid(q.value(0).toString());
                previousPayload = q.value(3).toByteArray();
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
        if (payload != previousPayload) {
            auto history = appendLanObservation(
                observation.workspaceId, device, "device", observation.observedAt,
                {{"type", "lan_device"}, {"version", 1}, {"value", observation.toJson()}});
            if (!history)
                return history;
        }
        output =
            LanDeviceRecord{profile, observation.workspaceId, first, observation.observedAt, observation};
        return success();
    });
    return saved && output ? Result<LanDeviceRecord>::success(*output)
                           : Result<LanDeviceRecord>::failure(saved ? corruptDevice() : saved.error());
}
Status CoreRepository::appendLanObservation(const QUuid &workspace, const QUuid &device, const QString &kind,
                                            const QDateTime &at, const QJsonObject &payload) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    if (workspace.isNull() || !at.isValid() ||
        (kind != "device" && kind != "snapshot" && kind != "reachability"))
        return Status::failure(corruptDevice());
    auto bytes = QJsonDocument(payload).toJson(QJsonDocument::Compact);
    if (bytes.size() > 1048576)
        return Status::failure(corruptDevice());
    QUuid id = QUuid::createUuid();
    QSqlQuery row(store_.database());
    row.prepare("INSERT INTO observations(id,subject_id,observed_at,payload) VALUES(?,?,?,?)");
    row.addBindValue(key(id));
    row.addBindValue(key(device.isNull() ? workspace : device));
    row.addBindValue(at.toMSecsSinceEpoch());
    row.addBindValue(QString::fromUtf8(bytes));
    if (!row.exec())
        return Status::failure(storageError("Append LAN history"));
    QSqlQuery link(store_.database());
    link.prepare("INSERT INTO lan_observation_links VALUES(?,?,?,?)");
    link.addBindValue(key(id));
    link.addBindValue(key(workspace));
    link.addBindValue(device.isNull() ? QVariant(QMetaType::fromType<QString>()) : QVariant(key(device)));
    link.addBindValue(kind);
    return link.exec() ? success() : Status::failure(storageError("Link LAN history"));
}
Result<QVector<LanDeviceObservation>> CoreRepository::deviceHistory(const QUuid &workspace,
                                                                    const QUuid &device, int limit) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<LanDeviceObservation>>::failure(ready.error());
    if (workspace.isNull() || device.isNull() || limit < 1 || limit > 1000)
        return Result<QVector<LanDeviceObservation>>::failure(corruptDevice());
    QSqlQuery q(store_.database());
    q.prepare("SELECT o.payload FROM observations o JOIN lan_observation_links l ON l.observation_id=o.id "
              "WHERE l.workspace_id=? AND l.device_id=? AND l.kind='device' ORDER BY o.observed_at "
              "DESC,o.rowid DESC LIMIT ?");
    q.addBindValue(key(workspace));
    q.addBindValue(key(device));
    q.addBindValue(limit);
    if (!q.exec())
        return Result<QVector<LanDeviceObservation>>::failure(storageError("Read device address history"));
    QVector<LanDeviceObservation> result;
    while (q.next()) {
        auto bytes = q.value(0).toByteArray();
        if (bytes.size() > 1048576)
            return Result<QVector<LanDeviceObservation>>::failure(corruptDevice());
        auto doc = QJsonDocument::fromJson(bytes);
        if (doc.object().value("type") != "lan_device")
            return Result<QVector<LanDeviceObservation>>::failure(corruptDevice());
        auto value = LanDeviceObservation::fromJson(doc.object().value("value").toObject());
        if (!value || value.value().workspaceId != workspace || value.value().deviceId != device)
            return Result<QVector<LanDeviceObservation>>::failure(corruptDevice());
        result.push_back(value.value());
    }
    return Result<QVector<LanDeviceObservation>>::success(result);
}
Result<DevicePreferences> CoreRepository::devicePreferences(const QUuid &device) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<DevicePreferences>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT p.alias,p.category,p.favorite FROM devices d LEFT JOIN device_preferences p ON "
              "p.device_id=d.id WHERE d.id=?");
    q.addBindValue(key(device));
    if (!q.exec())
        return Result<DevicePreferences>::failure(storageError("Read device preferences"));
    if (!q.next())
        return Result<DevicePreferences>::failure(
            {ErrorCode::Conflict, "This device profile no longer exists.", false, "device_repository"});
    DevicePreferences value{device, q.value(0).toString(), static_cast<DeviceCategory>(q.value(1).toInt()),
                            q.value(2).toInt() != 0};
    auto valid = value.validate();
    return valid ? Result<DevicePreferences>::success(value)
                 : Result<DevicePreferences>::failure(valid.error());
}
Status CoreRepository::saveDevicePreferences(const DevicePreferences &value) {
    auto valid = value.validate();
    if (!valid)
        return valid;
    valid = store_.checkThread();
    if (!valid)
        return valid;
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO device_preferences(device_id,alias,category,favorite) VALUES(?,?,?,?) ON "
              "CONFLICT(device_id) DO UPDATE SET "
              "alias=excluded.alias,category=excluded.category,favorite=excluded.favorite");
    q.addBindValue(key(value.deviceId));
    q.addBindValue(value.alias.isNull() ? QString("") : value.alias.trimmed());
    q.addBindValue(int(value.category));
    q.addBindValue(value.favorite ? 1 : 0);
    return q.exec() ? success() : Status::failure(storageError("Save device preferences"));
}
} // namespace netraxis
namespace netraxis {
Status CoreRepository::append(const LanWorkspaceSnapshot &snapshot) {
    auto valid = snapshot.validate();
    if (!valid)
        return valid;
    return store_.savepoint([&] {
        return appendLanObservation(snapshot.workspaceId, {}, "snapshot", snapshot.recordedAt,
                                    snapshot.toJson());
    });
}
Status CoreRepository::append(const DeviceEchoObservation &observation) {
    auto valid = observation.validate();
    if (!valid)
        return valid;
    auto records = lanDevices(observation.workspaceId);
    if (!records)
        return Status::failure(records.error());
    auto found = std::find_if(records.value().cbegin(), records.value().cend(),
                              [&](const auto &record) { return record.profile.id == observation.deviceId; });
    if (found == records.value().cend() || found->latest.identityConflict ||
        found->lastSeen > observation.sample.measuredAt)
        return Status::failure({ErrorCode::Conflict,
                                "The selected device observation changed before the echo completed.", false,
                                "device_repository"});
    bool known = false;
    for (const auto &fact : found->latest.addresses)
        known |= fact.address && *fact.address == *observation.address;
    if (!known)
        return Status::failure({ErrorCode::Conflict,
                                "The measured address is no longer observed for this device.", false,
                                "device_repository"});
    return store_.savepoint([&]() -> Status {
        auto saved = appendLanObservation(observation.workspaceId, observation.deviceId, "reachability",
                                          observation.sample.measuredAt, observation.toJson());
        if (!saved || observation.sample.outcome != EchoOutcome::Responded)
            return saved;
        auto latest = found->latest;
        latest.observedAt = observation.sample.measuredAt;
        latest.presence = DevicePresence::Reachable;
        Evidence evidence{QUuid::createUuid(),
                          observation.deviceId,
                          EvidenceKind::Observed,
                          observation.sample.source,
                          "Selected device echo",
                          observation.sample.measuredAt,
                          {},
                          5000,
                          Availability::ReadOnly,
                          {}};
        latest.addresses.removeIf(
            [](const auto &fact) { return fact.kind == DeviceEvidenceKind::EchoReply; });
        if (latest.addresses.size() >= 64)
            latest.addresses.removeLast();
        latest.addresses.push_back(
            {observation.address, DeviceEvidenceKind::EchoReply, "echo reply", evidence});
        auto updated = observeDevice(latest, observation.deviceId);
        return updated ? success() : Status::failure(updated.error());
    });
}
} // namespace netraxis
