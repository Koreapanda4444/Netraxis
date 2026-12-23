#include "CoreRepository.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
namespace {
QString id(const QUuid &v) { return v.toString(QUuid::WithoutBraces); }
Error corrupt() {
    return {ErrorCode::CorruptData, "A stored network record is invalid.", false, "repository"};
}
QJsonObject encode(const NetworkInterface &v) {
    QJsonObject o{{"id", id(v.id)},       {"host", id(v.hostId)},
                  {"native", v.nativeId}, {"name", v.name},
                  {"kind", int(v.kind)},  {"hardware", QString::fromLatin1(v.hardwareAddress.toHex())}};
    if (v.operational)
        o.insert("operational", *v.operational);
    if (v.mtu)
        o.insert("mtu", double(*v.mtu));
    QJsonArray addresses;
    for (const auto &a : v.addresses)
        addresses.append(QJsonObject{{"address", a.address->text()},
                                     {"prefix", a.prefix},
                                     {"origin", int(a.origin)},
                                     {"preferred", a.preferredUntil.toUTC().toString(Qt::ISODateWithMs)},
                                     {"valid", a.validUntil.toUTC().toString(Qt::ISODateWithMs)}});
    o.insert("addresses", addresses);
    return o;
}
Result<NetworkInterface> decodeInterface(const QJsonObject &o) {
    NetworkInterface v;
    v.id = QUuid(o.value("id").toString());
    v.hostId = QUuid(o.value("host").toString());
    v.nativeId = o.value("native").toString();
    v.name = o.value("name").toString();
    v.kind = static_cast<InterfaceKind>(o.value("kind").toInt(-1));
    auto hex = o.value("hardware").toString().toLatin1();
    v.hardwareAddress = QByteArray::fromHex(hex);
    if (v.hardwareAddress.toHex() != hex.toLower() || !o.value("addresses").isArray())
        return Result<NetworkInterface>::failure(corrupt());
    if (o.contains("operational")) {
        if (!o.value("operational").isBool())
            return Result<NetworkInterface>::failure(corrupt());
        v.operational = o.value("operational").toBool();
    }
    if (o.contains("mtu")) {
        double n = o.value("mtu").toDouble(-1);
        if (n < 1 || n > 4294967295.0 || n != quint32(n))
            return Result<NetworkInterface>::failure(corrupt());
        v.mtu = quint32(n);
    }
    for (const auto &entry : o.value("addresses").toArray()) {
        if (!entry.isObject())
            return Result<NetworkInterface>::failure(corrupt());
        auto a = entry.toObject();
        auto parsed = IpAddress::parse(a.value("address").toString());
        if (!parsed)
            return Result<NetworkInterface>::failure(corrupt());
        v.addresses.push_back({parsed.value(), a.value("prefix").toInt(-1),
                               static_cast<AddressOrigin>(a.value("origin").toInt(-1)),
                               QDateTime::fromString(a.value("preferred").toString(), Qt::ISODateWithMs),
                               QDateTime::fromString(a.value("valid").toString(), Qt::ISODateWithMs)});
    }
    return v.validate() ? Result<NetworkInterface>::success(v) : Result<NetworkInterface>::failure(corrupt());
}
} // namespace
Status CoreRepository::put(const QString &table, const QString &column, const QUuid &key, const QUuid &parent,
                           const QJsonObject &payload) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    QSqlQuery q(store_.database());
    q.prepare(QString("INSERT INTO %1(id,%2,payload) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET "
                      "%2=excluded.%2,payload=excluded.payload")
                  .arg(table, column));
    q.addBindValue(id(key));
    q.addBindValue(id(parent));
    q.addBindValue(QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact)));
    return q.exec() ? success() : Status::failure(storageError("Save network record"));
}
Result<QVector<QJsonObject>> CoreRepository::rows(const QString &table, const QString &column,
                                                  const QUuid &parent) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<QJsonObject>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare(QString("SELECT payload FROM %1 WHERE %2=? ORDER BY id").arg(table, column));
    q.addBindValue(id(parent));
    if (!q.exec())
        return Result<QVector<QJsonObject>>::failure(storageError("Read network records"));
    QVector<QJsonObject> result;
    while (q.next()) {
        auto doc = QJsonDocument::fromJson(q.value(0).toByteArray());
        if (!doc.isObject())
            return Result<QVector<QJsonObject>>::failure(corrupt());
        result.push_back(doc.object());
    }
    return Result<QVector<QJsonObject>>::success(result);
}
Status CoreRepository::save(const NetworkWorkspace &v) {
    auto valid = v.validate();
    if (!valid)
        return valid;
    valid = store_.checkThread();
    if (!valid)
        return valid;
    return store_.savepoint([&]() -> Status {
        auto records = workspaces();
        if (!records)
            return Status::failure(records.error());
        bool exists = false;
        auto key = [](const QString &name) {
            return name.normalized(QString::NormalizationForm_KC).simplified().toCaseFolded();
        };
        for (const auto &record : records.value()) {
            if (record.id == v.id) {
                exists = true;
                if (record.createdAt != v.createdAt)
                    return Status::failure({ErrorCode::Conflict,
                                            "A workspace creation time cannot be changed.", false,
                                            "workspace_registry"});
            } else if (key(record.name) == key(v.name))
                return Status::failure({ErrorCode::Conflict, "A workspace with this name already exists.",
                                        false, "workspace_registry"});
        }
        if (!exists && records.value().size() >= 256)
            return Status::failure({ErrorCode::InvalidInput, "At most 256 workspaces can be registered.",
                                    false, "workspace_registry"});
        QSqlQuery q(store_.database());
        q.prepare(
            "INSERT INTO workspaces(id,name,created_at,description,enabled,policy,updated_at) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "name=excluded.name,description=excluded.description,enabled=excluded.enabled,policy=excluded."
            "policy,updated_at=excluded.updated_at");
        q.addBindValue(id(v.id));
        q.addBindValue(v.name);
        q.addBindValue(v.createdAt.toUTC().toString(Qt::ISODateWithMs));
        q.addBindValue(v.description.isNull() ? QString("") : v.description);
        q.addBindValue(v.enabled ? 1 : 0);
        q.addBindValue(int(v.policy));
        q.addBindValue(
            (v.updatedAt.isValid() ? v.updatedAt : v.createdAt).toUTC().toString(Qt::ISODateWithMs));
        return q.exec() ? success() : Status::failure(storageError("Save workspace"));
    });
}
Result<QVector<NetworkWorkspace>> CoreRepository::workspaces() {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<NetworkWorkspace>>::failure(ready.error());
    QSqlQuery q(store_.database());
    if (!q.exec("SELECT id,name,created_at,description,enabled,policy,updated_at FROM workspaces ORDER BY "
                "name,id"))
        return Result<QVector<NetworkWorkspace>>::failure(storageError("Read workspaces"));
    QVector<NetworkWorkspace> result;
    while (q.next()) {
        NetworkWorkspace v{QUuid(q.value(0).toString()),
                           q.value(1).toString(),
                           QDateTime::fromString(q.value(2).toString(), Qt::ISODateWithMs),
                           {},
                           true,
                           WorkspacePolicy::RecognizeWhenConfident,
                           {}};
        v.description = q.value(3).toString();
        v.enabled = q.value(4).toInt() != 0;
        v.policy = static_cast<WorkspacePolicy>(q.value(5).toInt());
        v.updatedAt = QDateTime::fromString(q.value(6).toString(), Qt::ISODateWithMs);
        if (q.value(6).toString().isEmpty())
            v.updatedAt = v.createdAt;
        if (!v.validate() || !v.updatedAt.isValid())
            return Result<QVector<NetworkWorkspace>>::failure(corrupt());
        result.push_back(v);
    }
    return Result<QVector<NetworkWorkspace>>::success(result);
}
Status CoreRepository::rememberNetwork(const QUuid &workspace, const NetworkFingerprint &fingerprint) {
    auto valid = fingerprint.validate();
    if (!valid)
        return valid;
    if (workspace.isNull())
        return Status::failure(corrupt());
    auto payload = QJsonDocument(fingerprint.toJson()).toJson(QJsonDocument::Compact);
    if (payload.size() > 65536)
        return Status::failure(corrupt());
    return store_.savepoint([&]() -> Status {
        auto saved = rememberedNetworks(workspace);
        if (!saved)
            return Status::failure(saved.error());
        bool exists = false;
        for (const auto &item : saved.value())
            exists |= item.digest() == fingerprint.digest();
        if (!exists && saved.value().size() >= 16)
            return Status::failure(
                {ErrorCode::InvalidInput,
                 "A workspace can remember at most 16 networks. Remove an old network before adding another.",
                 false, "workspace_registry"});
        QSqlQuery q(store_.database());
        q.prepare("INSERT INTO workspace_fingerprints(id,workspace_id,digest,observed_at,payload) "
                  "VALUES(?,?,?,?,?) ON CONFLICT(workspace_id,digest) DO UPDATE SET "
                  "observed_at=excluded.observed_at,payload=excluded.payload");
        q.addBindValue(id(QUuid::createUuid()));
        q.addBindValue(id(workspace));
        q.addBindValue(QString::fromLatin1(fingerprint.digest()));
        q.addBindValue(fingerprint.observedAt.toMSecsSinceEpoch());
        q.addBindValue(QString::fromUtf8(payload));
        return q.exec() ? success() : Status::failure(storageError("Remember workspace network"));
    });
}
Result<QVector<NetworkFingerprint>> CoreRepository::rememberedNetworks(const QUuid &workspace) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<NetworkFingerprint>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare(
        "SELECT digest,payload FROM workspace_fingerprints WHERE workspace_id=? ORDER BY observed_at,digest");
    q.addBindValue(id(workspace));
    if (!q.exec())
        return Result<QVector<NetworkFingerprint>>::failure(
            storageError("Read remembered workspace networks"));
    QVector<NetworkFingerprint> result;
    while (q.next()) {
        auto payload = q.value(1).toByteArray();
        if (payload.size() > 65536)
            return Result<QVector<NetworkFingerprint>>::failure(corrupt());
        auto doc = QJsonDocument::fromJson(payload);
        if (!doc.isObject())
            return Result<QVector<NetworkFingerprint>>::failure(corrupt());
        auto value = NetworkFingerprint::fromJson(doc.object());
        if (!value || value.value().digest() != q.value(0).toByteArray())
            return Result<QVector<NetworkFingerprint>>::failure(corrupt());
        result.push_back(value.value());
    }
    return Result<QVector<NetworkFingerprint>>::success(result);
}
Status CoreRepository::forgetNetwork(const QUuid &workspace, const QByteArray &digest) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    if (workspace.isNull() || digest.size() != 64 || QByteArray::fromHex(digest).toHex() != digest)
        return Status::failure(corrupt());
    QSqlQuery q(store_.database());
    q.prepare("DELETE FROM workspace_fingerprints WHERE workspace_id=? AND digest=?");
    q.addBindValue(id(workspace));
    q.addBindValue(QString::fromLatin1(digest));
    return q.exec() ? success() : Status::failure(storageError("Forget workspace network"));
}
Status CoreRepository::save(const Host &v, const QUuid &workspace) {
    auto valid = v.validate();
    return valid ? put("hosts", "workspace_id", v.id, workspace,
                       {{"id", id(v.id)}, {"native", v.nativeId}, {"name", v.name}, {"platform", v.platform}})
                 : valid;
}
Result<QVector<Host>> CoreRepository::hosts(const QUuid &workspace) {
    auto objects = rows("hosts", "workspace_id", workspace);
    if (!objects)
        return Result<QVector<Host>>::failure(objects.error());
    QVector<Host> result;
    for (const auto &o : objects.value()) {
        Host v{QUuid(o.value("id").toString()), o.value("native").toString(), o.value("name").toString(),
               o.value("platform").toString()};
        if (!v.validate())
            return Result<QVector<Host>>::failure(corrupt());
        result.push_back(v);
    }
    return Result<QVector<Host>>::success(result);
}
Status CoreRepository::save(const NetworkInterface &v) {
    auto valid = v.validate();
    return valid ? put("interfaces", "host_id", v.id, v.hostId, encode(v)) : valid;
}
Result<QVector<NetworkInterface>> CoreRepository::interfaces(const QUuid &host) {
    auto objects = rows("interfaces", "host_id", host);
    if (!objects)
        return Result<QVector<NetworkInterface>>::failure(objects.error());
    QVector<NetworkInterface> result;
    for (const auto &o : objects.value()) {
        auto v = decodeInterface(o);
        if (!v)
            return Result<QVector<NetworkInterface>>::failure(v.error());
        result.push_back(v.value());
    }
    return Result<QVector<NetworkInterface>>::success(result);
}
Status CoreRepository::save(const RouterProfile &v) {
    auto valid = v.validate();
    if (!valid)
        return valid;
    return store_.savepoint([&]() -> Status {
        auto saved = put("routers", "workspace_id", v.id, v.workspaceId,
                         {{"id", id(v.id)},
                          {"workspace", id(v.workspaceId)},
                          {"name", v.name},
                          {"adapter", v.adapterId},
                          {"credential_ref", v.credentialRef},
                          {"endpoint", v.endpoint.toString()},
                          {"plaintext_acknowledged", v.plaintextAcknowledged}});
        return saved ? bindRouter(v.workspaceId, v.id) : saved;
    });
}
Result<QVector<RouterProfile>> CoreRepository::routers(const QUuid &workspace) {
    auto objects = rows("routers", "workspace_id", workspace);
    if (!objects)
        return Result<QVector<RouterProfile>>::failure(objects.error());
    QVector<RouterProfile> result;
    for (const auto &o : objects.value()) {
        RouterProfile v{QUuid(o.value("id").toString()),
                        QUuid(o.value("workspace").toString()),
                        o.value("name").toString(),
                        o.value("adapter").toString(),
                        o.value("credential_ref").toString(),
                        QUrl(o.value("endpoint").toString()),
                        o.value("plaintext_acknowledged").toBool()};
        if (!v.validate())
            return Result<QVector<RouterProfile>>::failure(corrupt());
        result.push_back(v);
    }
    return Result<QVector<RouterProfile>>::success(result);
}
Status CoreRepository::save(const LanDevice &v) {
    auto valid = v.validate();
    if (!valid)
        return valid;
    QJsonArray addresses;
    for (const auto &address : v.addresses)
        addresses.append(address.text());
    return store_.savepoint([&]() -> Status {
        auto saved = put("devices", "workspace_id", v.id, v.workspaceId,
                         {{"id", id(v.id)},
                          {"workspace", id(v.workspaceId)},
                          {"name", v.name},
                          {"hardware", QString::fromLatin1(v.hardwareAddress.toHex())},
                          {"addresses", addresses}});
        return saved ? bindDevice(v.workspaceId, v.id) : saved;
    });
}
Result<QVector<LanDevice>> CoreRepository::devices(const QUuid &workspace) {
    auto objects = rows("devices", "workspace_id", workspace);
    if (!objects)
        return Result<QVector<LanDevice>>::failure(objects.error());
    QVector<LanDevice> result;
    for (const auto &o : objects.value()) {
        LanDevice v{QUuid(o.value("id").toString()),
                    QUuid(o.value("workspace").toString()),
                    o.value("name").toString(),
                    QByteArray::fromHex(o.value("hardware").toString().toLatin1()),
                    {}};
        for (const auto &entry : o.value("addresses").toArray()) {
            auto address = IpAddress::parse(entry.toString());
            if (!address)
                return Result<QVector<LanDevice>>::failure(corrupt());
            v.addresses.push_back(address.value());
        }
        if (!v.validate())
            return Result<QVector<LanDevice>>::failure(corrupt());
        result.push_back(v);
    }
    return Result<QVector<LanDevice>>::success(result);
}
Result<QVector<RouterProfile>> CoreRepository::registeredRouters() {
    auto records = workspaces();
    if (!records)
        return Result<QVector<RouterProfile>>::failure(records.error());
    QVector<RouterProfile> result;
    for (const auto &workspace : records.value()) {
        auto items = routers(workspace.id);
        if (!items)
            return Result<QVector<RouterProfile>>::failure(items.error());
        result += items.value();
    }
    return Result<QVector<RouterProfile>>::success(result);
}
Result<QVector<LanDevice>> CoreRepository::registeredDevices() {
    auto records = workspaces();
    if (!records)
        return Result<QVector<LanDevice>>::failure(records.error());
    QVector<LanDevice> result;
    for (const auto &workspace : records.value()) {
        auto items = devices(workspace.id);
        if (!items)
            return Result<QVector<LanDevice>>::failure(items.error());
        result += items.value();
    }
    return Result<QVector<LanDevice>>::success(result);
}
Status CoreRepository::bind(const QString &table, const QString &column, const QUuid &workspace,
                            const QUuid &entity, bool linked) {
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    if (workspace.isNull() || entity.isNull())
        return Status::failure(corrupt());
    QSqlQuery q(store_.database());
    q.prepare(
        linked
            ? QString("INSERT INTO %1(workspace_id,%2) VALUES(?,?) ON CONFLICT DO NOTHING").arg(table, column)
            : QString("DELETE FROM %1 WHERE workspace_id=? AND %2=?").arg(table, column));
    q.addBindValue(id(workspace));
    q.addBindValue(id(entity));
    return q.exec() ? success() : Status::failure(storageError("Update workspace profile relationship"));
}
Status CoreRepository::bindRouter(const QUuid &workspace, const QUuid &router, bool linked) {
    return bind("workspace_router_links", "router_id", workspace, router, linked);
}
Status CoreRepository::bindDevice(const QUuid &workspace, const QUuid &device, bool linked) {
    return bind("workspace_device_links", "device_id", workspace, device, linked);
}
Result<QVector<QUuid>> CoreRepository::links(const QString &table, const QString &column,
                                             const QUuid &workspace) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<QUuid>>::failure(ready.error());
    QSqlQuery q(store_.database());
    q.prepare(QString("SELECT %1 FROM %2 WHERE workspace_id=? ORDER BY %1").arg(column, table));
    q.addBindValue(id(workspace));
    if (!q.exec())
        return Result<QVector<QUuid>>::failure(storageError("Read workspace profile relationships"));
    QVector<QUuid> result;
    while (q.next()) {
        QUuid value(q.value(0).toString());
        if (value.isNull())
            return Result<QVector<QUuid>>::failure(corrupt());
        result.push_back(value);
    }
    return Result<QVector<QUuid>>::success(result);
}
Result<QVector<QUuid>> CoreRepository::linkedRouters(const QUuid &workspace) {
    return links("workspace_router_links", "router_id", workspace);
}
Result<QVector<QUuid>> CoreRepository::linkedDevices(const QUuid &workspace) {
    return links("workspace_device_links", "device_id", workspace);
}
Status CoreRepository::remove(EntityKind kind, const QUuid &key) {
    const QStringList tables{"workspaces", "hosts", "interfaces", "routers", "devices"};
    if (int(kind) < 0 || int(kind) >= tables.size() || key.isNull())
        return Status::failure(corrupt());
    auto ready = store_.checkThread();
    if (!ready)
        return ready;
    if (kind == EntityKind::Router || kind == EntityKind::Workspace) {
        auto registered = registeredRouters();
        if (!registered)
            return Status::failure(registered.error());
        for (const auto &profile : registered.value())
            if ((kind == EntityKind::Router ? profile.id == key : profile.workspaceId == key) &&
                !profile.credentialRef.isEmpty())
                return Status::failure({ErrorCode::Conflict,
                                        "Forget saved router passwords in Routers before deleting their "
                                        "profile or owning workspace.",
                                        false, "storage"});
    }
    QSqlQuery q(store_.database());
    q.prepare("DELETE FROM " + tables[int(kind)] + " WHERE id=?");
    q.addBindValue(id(key));
    return q.exec() ? success() : Status::failure(storageError("Delete record"));
}
Status CoreRepository::append(const Observation<NetworkInterface> &v) {
    auto valid = v.value.validate();
    if (!valid)
        return valid;
    valid = v.evidence.validate();
    if (!valid)
        return valid;
    if (v.evidence.subjectId != v.value.id)
        return Status::failure(corrupt());
    valid = store_.checkThread();
    if (!valid)
        return valid;
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO observations(id,subject_id,observed_at,payload) VALUES(?,?,?,?)");
    q.addBindValue(id(v.evidence.id));
    q.addBindValue(id(v.value.id));
    q.addBindValue(v.evidence.observedAt.toMSecsSinceEpoch());
    q.addBindValue(QString::fromUtf8(
        QJsonDocument(QJsonObject{{"value", encode(v.value)}, {"evidence", v.evidence.toJson()}})
            .toJson(QJsonDocument::Compact)));
    return q.exec() ? success() : Status::failure(storageError("Save observation"));
}
Status CoreRepository::append(const WorkspaceObservation &value) {
    auto valid = value.validate();
    if (!valid)
        return valid;
    valid = store_.checkThread();
    if (!valid)
        return valid;
    auto payload = QJsonDocument(value.toJson()).toJson(QJsonDocument::Compact);
    if (payload.size() > 1048576)
        return Status::failure(corrupt());
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO observations(id,subject_id,observed_at,payload,workspace_id) VALUES(?,?,?,?,?)");
    q.addBindValue(id(value.id));
    q.addBindValue(id(value.workspaceId));
    q.addBindValue(value.observedAt.toMSecsSinceEpoch());
    q.addBindValue(QString::fromUtf8(payload));
    q.addBindValue(id(value.workspaceId));
    return q.exec() ? success() : Status::failure(storageError("Record workspace observation"));
}
Result<QVector<WorkspaceObservation>> CoreRepository::workspaceHistory(const QUuid &workspace, int limit) {
    auto ready = store_.checkThread();
    if (!ready)
        return Result<QVector<WorkspaceObservation>>::failure(ready.error());
    if (workspace.isNull() || limit < 1 || limit > 1000)
        return Result<QVector<WorkspaceObservation>>::failure(corrupt());
    QSqlQuery q(store_.database());
    q.prepare("SELECT id,observed_at,payload FROM observations WHERE workspace_id=? ORDER BY observed_at "
              "DESC,id DESC LIMIT ?");
    q.addBindValue(id(workspace));
    q.addBindValue(limit);
    if (!q.exec())
        return Result<QVector<WorkspaceObservation>>::failure(storageError("Read workspace history"));
    QVector<WorkspaceObservation> result;
    while (q.next()) {
        auto bytes = q.value(2).toByteArray();
        if (bytes.size() > 1048576)
            return Result<QVector<WorkspaceObservation>>::failure(corrupt());
        auto doc = QJsonDocument::fromJson(bytes);
        if (!doc.isObject())
            return Result<QVector<WorkspaceObservation>>::failure(corrupt());
        auto value = WorkspaceObservation::fromJson(doc.object());
        if (!value || value.value().workspaceId != workspace ||
            value.value().id != QUuid(q.value(0).toString()) ||
            value.value().observedAt.toMSecsSinceEpoch() != q.value(1).toLongLong())
            return Result<QVector<WorkspaceObservation>>::failure(corrupt());
        result.push_back(value.value());
    }
    return Result<QVector<WorkspaceObservation>>::success(result);
}
} // namespace netraxis
