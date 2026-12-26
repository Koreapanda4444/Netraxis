#include "PublishedServiceStore.h"
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Publication ownership record is inconsistent or exceeds its bounds.",
            false, "published_services"};
}
QString uuid(const QUuid &id) { return id.toString(QUuid::WithoutBraces); }
QString json(const QJsonObject &o) {
    return QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact));
}
bool transitionAllowed(PublicationState a, PublicationState b) {
    if (a == b)
        return true;
    if (a == PublicationState::Closed)
        return false;
    if (b == PublicationState::Uncertain)
        return true;
    switch (a) {
    case PublicationState::Preparing:
        return b == PublicationState::Partial || b == PublicationState::Closed;
    case PublicationState::Partial:
        return b == PublicationState::Published || b == PublicationState::Closing;
    case PublicationState::Published:
        return b == PublicationState::Closing;
    case PublicationState::Closing:
        return b == PublicationState::Closed || b == PublicationState::Partial;
    case PublicationState::Uncertain:
        return b == PublicationState::Closing || b == PublicationState::Partial ||
               b == PublicationState::Closed;
    case PublicationState::Closed:
        return false;
    }
    return false;
}
} // namespace
QByteArray publicationDigest(const QJsonObject &o) {
    return QCryptographicHash::hash(QJsonDocument(o).toJson(QJsonDocument::Compact),
                                    QCryptographicHash::Sha256)
        .toHex();
}
Status ManagedSettingReceipt::validate() const {
    if (!setting.validate() || nativeResourceId.isEmpty() || nativeResourceId.size() > 1024 ||
        nativeResourceId.contains(QChar::Null) || adapterId.isEmpty() || adapterId.size() > 128 ||
        targetIdentity.isEmpty() || targetIdentity.size() > 512 || desiredDigest.size() != 64 ||
        QByteArray::fromHex(desiredDigest).toHex() != desiredDigest || !verification.validate() ||
        verification.subjectId != setting.deviceId ||
        verification.kind != (setting.kind == SettingKind::HostFirewall ? EvidenceKind::Observed
                                                                        : EvidenceKind::DeviceReported))
        return Status::failure(invalid());
    return success();
}
QJsonObject ManagedSettingReceipt::toJson() const {
    return {{"setting", setting.toJson()},
            {"resource", nativeResourceId},
            {"adapter", adapterId},
            {"identity", targetIdentity},
            {"digest", QString::fromLatin1(desiredDigest)},
            {"verification", verification.toJson()},
            {"removed", removed}};
}
Result<ManagedSettingReceipt> ManagedSettingReceipt::fromJson(const QJsonObject &o) {
    ManagedSettingReceipt r;
    auto s = PlannedSetting::fromJson(o.value("setting").toObject());
    auto e = Evidence::fromJson(o.value("verification").toObject());
    if (!s || !e || !o.value("removed").isBool())
        return Result<ManagedSettingReceipt>::failure(invalid());
    r.setting = s.value();
    r.verification = e.value();
    r.nativeResourceId = o.value("resource").toString();
    r.adapterId = o.value("adapter").toString();
    r.targetIdentity = o.value("identity").toString();
    r.desiredDigest = o.value("digest").toString().toLatin1();
    r.removed = o.value("removed").toBool();
    auto v = r.validate();
    return v ? Result<ManagedSettingReceipt>::success(r) : Result<ManagedSettingReceipt>::failure(v.error());
}
Status PublishedServiceStore::create(const ServicePublishIntent &i, const ListeningService &s) {
    auto thread = store_.checkThread();
    if (!thread)
        return thread;
    auto valid = i.validateFor(s);
    if (!valid)
        return valid;
    if (QJsonDocument(QJsonObject{{"intent", i.toJson()}, {"service", s.toJson()}})
            .toJson(QJsonDocument::Compact)
            .size() > 1024 * 1024)
        return Status::failure(invalid());
    QSqlQuery q(store_.database());
    q.prepare("INSERT INTO published_services(id,workspace_id,state,created_at,updated_at,payload) "
              "VALUES(?,?,0,?,?,?)");
    q.addBindValue(uuid(i.id));
    q.addBindValue(uuid(i.context.workspaceId));
    auto now = QDateTime::currentMSecsSinceEpoch();
    q.addBindValue(now);
    q.addBindValue(now);
    q.addBindValue(json({{"intent", i.toJson()}, {"service", s.toJson()}}));
    return q.exec() ? success() : Status::failure(storageError("Create publication ownership record"));
}
Result<PublishedService> PublishedServiceStore::get(const QUuid &id) {
    auto thread = store_.checkThread();
    if (!thread)
        return Result<PublishedService>::failure(thread.error());
    QSqlQuery q(store_.database());
    q.prepare("SELECT workspace_id,state,created_at,updated_at,payload FROM published_services WHERE id=?");
    q.addBindValue(uuid(id));
    if (!q.exec())
        return Result<PublishedService>::failure(storageError("Read published service"));
    if (!q.next())
        return Result<PublishedService>::failure(
            {ErrorCode::InvalidInput, "Publication record not found.", false, "published_services"});
    auto data = q.value(4).toByteArray();
    if (data.size() > 1024 * 1024)
        return Result<PublishedService>::failure(invalid());
    auto o = QJsonDocument::fromJson(data).object();
    auto i = ServicePublishIntent::fromJson(o.value("intent").toObject());
    auto s = ListeningService::fromJson(o.value("service").toObject());
    int state = q.value(1).toInt();
    if (!i || !s || i.value().id != id || i.value().context.workspaceId != QUuid(q.value(0).toString()) ||
        i.value().serviceId != s.value().id || state < 0 || state > 5)
        return Result<PublishedService>::failure(invalid());
    PublishedService out;
    out.intent = i.value();
    out.service = s.value();
    out.state = PublicationState(state);
    out.createdAt = QDateTime::fromMSecsSinceEpoch(q.value(2).toLongLong()).toUTC();
    out.updatedAt = QDateTime::fromMSecsSinceEpoch(q.value(3).toLongLong()).toUTC();
    QSqlQuery receipts(store_.database());
    receipts.prepare("SELECT id,device_id,resource_id,desired_digest,payload FROM managed_service_settings "
                     "WHERE publication_id=? ORDER BY ordinal");
    receipts.addBindValue(uuid(id));
    if (!receipts.exec())
        return Result<PublishedService>::failure(storageError("Read managed settings"));
    while (receipts.next()) {
        if (out.receipts.size() >= 512 || receipts.value(4).toByteArray().size() > 131072)
            return Result<PublishedService>::failure(invalid());
        auto r = ManagedSettingReceipt::fromJson(
            QJsonDocument::fromJson(receipts.value(4).toByteArray()).object());
        if (!r || r.value().setting.ownerId != id ||
            r.value().setting.id != QUuid(receipts.value(0).toString()) ||
            r.value().setting.deviceId != QUuid(receipts.value(1).toString()) ||
            r.value().nativeResourceId != receipts.value(2).toString() ||
            r.value().desiredDigest != receipts.value(3).toByteArray())
            return Result<PublishedService>::failure(invalid());
        out.receipts << r.value();
    }
    return Result<PublishedService>::success(out);
}
Result<QVector<PublishedService>> PublishedServiceStore::list(const QUuid &workspace) {
    auto thread = store_.checkThread();
    if (!thread)
        return Result<QVector<PublishedService>>::failure(thread.error());
    if (workspace.isNull())
        return Result<QVector<PublishedService>>::failure(invalid());
    QSqlQuery q(store_.database());
    q.prepare("SELECT id FROM published_services WHERE workspace_id=? ORDER BY updated_at DESC LIMIT 501");
    q.addBindValue(uuid(workspace));
    if (!q.exec())
        return Result<QVector<PublishedService>>::failure(storageError("List published services"));
    QVector<QUuid> ids;
    while (q.next())
        ids << QUuid(q.value(0).toString());
    if (ids.size() > 500)
        return Result<QVector<PublishedService>>::failure(invalid());
    QVector<PublishedService> out;
    for (const auto &id : ids) {
        auto r = get(id);
        if (!r)
            return Result<QVector<PublishedService>>::failure(r.error());
        out << r.value();
    }
    return Result<QVector<PublishedService>>::success(out);
}
Status PublishedServiceStore::append(const QUuid &id, const ManagedSettingReceipt &r) {
    auto valid = r.validate();
    if (!valid)
        return valid;
    if (r.setting.ownerId != id || r.removed || r.setting.operation != "create" ||
        r.verification.freshness() != Freshness::Fresh)
        return Status::failure(invalid());
    return store_.transaction([&]() -> Status {
        auto p = get(id);
        if (!p)
            return Status::failure(p.error());
        if ((p.value().state != PublicationState::Preparing &&
             p.value().state != PublicationState::Partial) ||
            p.value().receipts.size() >= 512)
            return Status::failure(invalid());
        QSqlQuery q(store_.database());
        q.prepare("INSERT INTO "
                  "managed_service_settings(id,publication_id,device_id,resource_id,desired_digest,ordinal,"
                  "payload) VALUES(?,?,?,?,?,?,?)");
        q.addBindValue(uuid(r.setting.id));
        q.addBindValue(uuid(id));
        q.addBindValue(uuid(r.setting.deviceId));
        q.addBindValue(r.nativeResourceId);
        q.addBindValue(r.desiredDigest);
        q.addBindValue(p.value().receipts.size());
        q.addBindValue(json(r.toJson()));
        if (!q.exec())
            return Status::failure(storageError("Record verified managed setting"));
        return transition(id, PublicationState::Partial);
    });
}
Status PublishedServiceStore::transition(const QUuid &id, PublicationState state) {
    auto p = get(id);
    if (!p)
        return Status::failure(p.error());
    if (!transitionAllowed(p.value().state, state))
        return Status::failure(invalid());
    if (state == PublicationState::Closed)
        for (const auto &r : p.value().receipts)
            if (!r.removed)
                return Status::failure({ErrorCode::Conflict,
                                        "Managed settings remain; the service cannot be marked closed.",
                                        false, "published_services"});
    if (state == PublicationState::Published && p.value().receipts.isEmpty())
        return Status::failure(invalid());
    QSqlQuery q(store_.database());
    q.prepare("UPDATE published_services SET state=?,updated_at=? WHERE id=? AND state=?");
    q.addBindValue(int(state));
    q.addBindValue(QDateTime::currentMSecsSinceEpoch());
    q.addBindValue(uuid(id));
    q.addBindValue(int(p.value().state));
    return q.exec() && q.numRowsAffected() == 1
               ? success()
               : Status::failure(storageError("Transition publication state"));
}
Status PublishedServiceStore::removed(const QUuid &id, const QUuid &setting, const Evidence &e) {
    auto p = get(id);
    if (!p)
        return Status::failure(p.error());
    if (p.value().state != PublicationState::Closing || !e.validate() || e.freshness() != Freshness::Fresh)
        return Status::failure(invalid());
    for (auto r : p.value().receipts)
        if (r.setting.id == setting) {
            if (r.removed)
                return success();
            r.removed = true;
            r.verification = e;
            auto v = r.validate();
            if (!v)
                return v;
            QSqlQuery q(store_.database());
            q.prepare("UPDATE managed_service_settings SET payload=? WHERE id=? AND publication_id=?");
            q.addBindValue(json(r.toJson()));
            q.addBindValue(uuid(setting));
            q.addBindValue(uuid(id));
            return q.exec() && q.numRowsAffected() == 1
                       ? success()
                       : Status::failure(storageError("Record managed setting removal"));
        }
    return Status::failure(invalid());
}
} // namespace netraxis
