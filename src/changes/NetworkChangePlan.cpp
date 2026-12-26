#include "NetworkChangePlan.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::Conflict, "Change plan is invalid, modified, stale or belongs to another target.",
            false, "change_plan"};
}
bool validDigest(const QByteArray &d) { return d.size() == 64 && QByteArray::fromHex(d).toHex() == d; }
} // namespace
Status ChangeTarget::validate() const {
    if (deviceId.isNull() || adapterId.isEmpty() || adapterId.size() > 128 || identity.isEmpty() ||
        identity.size() > 512 || firmware.size() > 256 || !validDigest(profileRevision) ||
        (!pathRevision.isEmpty() && !validDigest(pathRevision)) ||
        (adapterId != "native" && (!sessionEpoch || firmware.isEmpty())))
        return Status::failure(invalid());
    return success();
}
QJsonObject ChangeTarget::toJson() const {
    return {{"device", deviceId.toString()},
            {"adapter", adapterId},
            {"identity", identity},
            {"firmware", firmware},
            {"profileRevision", QString::fromLatin1(profileRevision)},
            {"sessionEpoch", QString::number(sessionEpoch)},
            {"pathRevision", QString::fromLatin1(pathRevision)}};
}
Result<ChangeTarget> ChangeTarget::fromJson(const QJsonObject &o) {
    ChangeTarget t;
    t.deviceId = QUuid(o.value("device").toString());
    t.adapterId = o.value("adapter").toString();
    t.identity = o.value("identity").toString();
    t.firmware = o.value("firmware").toString();
    t.pathRevision = o.value("pathRevision").toString().toLatin1();
    t.profileRevision = o.value("profileRevision").toString().toLatin1();
    bool ok = false;
    t.sessionEpoch = o.value("sessionEpoch").toString().toULongLong(&ok);
    auto v = t.validate();
    return ok && v ? Result<ChangeTarget>::success(t) : Result<ChangeTarget>::failure(invalid());
}
Status PreparedChangeStep::validate() const {
    if (!setting.validate() || !target.validate() || target.deviceId != setting.deviceId ||
        nativeResourceId.isEmpty() || nativeResourceId.size() > 1024 || evidence.isEmpty() ||
        evidence.size() > 16 || QJsonDocument(before).toJson(QJsonDocument::Compact).size() > 65536 ||
        QJsonDocument(after).toJson(QJsonDocument::Compact).size() > 65536)
        return Status::failure(invalid());
    for (const auto &e : evidence)
        if (!e.validate() || e.subjectId != target.deviceId ||
            e.kind != (target.adapterId == "native" ? EvidenceKind::Observed : EvidenceKind::DeviceReported))
            return Status::failure(invalid());
    if (!before.value("exists").isBool() || !after.value("exists").isBool() ||
        (before == after &&
         !(setting.operation == "delete" && setting.desired.value("expectAbsent") == true &&
           before.value("exists") == false)) ||
        (setting.operation == "create" &&
         (before.value("exists") != false || after.value("exists") != true)) ||
        (setting.operation == "delete" && after.value("exists") != false))
        return Status::failure(invalid());
    return success();
}
QJsonObject PreparedChangeStep::toJson() const {
    QJsonArray e;
    for (const auto &p : evidence)
        e << p.toJson();
    return {{"setting", setting.toJson()},
            {"target", target.toJson()},
            {"resource", nativeResourceId},
            {"before", before},
            {"after", after},
            {"evidence", e}};
}
Result<PreparedChangeStep> PreparedChangeStep::fromJson(const QJsonObject &o) {
    PreparedChangeStep p;
    auto s = PlannedSetting::fromJson(o.value("setting").toObject());
    auto t = ChangeTarget::fromJson(o.value("target").toObject());
    if (!s || !t || !o.value("before").isObject() || !o.value("after").isObject() ||
        !o.value("evidence").isArray() || o.value("evidence").toArray().size() > 16)
        return Result<PreparedChangeStep>::failure(invalid());
    p.setting = s.value();
    p.target = t.value();
    p.nativeResourceId = o.value("resource").toString();
    p.before = o.value("before").toObject();
    p.after = o.value("after").toObject();
    for (const auto &j : o.value("evidence").toArray()) {
        auto e = Evidence::fromJson(j.toObject());
        if (!e)
            return Result<PreparedChangeStep>::failure(e.error());
        p.evidence << e.value();
    }
    auto v = p.validate();
    return v ? Result<PreparedChangeStep>::success(p) : Result<PreparedChangeStep>::failure(v.error());
}
Result<NetworkChangePlan> NetworkChangePlan::seal(const PublicationDraft &draft, ChangePurpose purpose,
                                                  const QVector<PreparedChangeStep> &prepared) {
    if (!draft.blockers.isEmpty() || !draft.intent.validate() || !draft.service.validate() ||
        draft.intent.serviceId != draft.service.id || prepared.isEmpty() || prepared.size() > 512 ||
        prepared.size() != draft.steps.size() ||
        (purpose == ChangePurpose::Publish && !draft.intent.validateFor(draft.service)))
        return Result<NetworkChangePlan>::failure(invalid());
    QJsonArray steps, warnings;
    for (qsizetype n = 0; n < prepared.size(); ++n) {
        const auto &p = prepared[n];
        if (p.setting.toJson() != draft.steps[n].toJson() || p.setting.ownerId != draft.intent.id ||
            p.setting.operation != (purpose == ChangePurpose::Publish ? "create" : "delete"))
            return Result<NetworkChangePlan>::failure(invalid());
        steps << p.toJson();
    }
    for (const auto &w : draft.warnings)
        warnings << w;
    auto now = QDateTime::currentDateTimeUtc();
    NetworkChangePlan plan;
    plan.document_ = {{"type", "network-change-plan-v1"},
                      {"id", QUuid::createUuid().toString()},
                      {"publication", draft.intent.id.toString()},
                      {"purpose", int(purpose)},
                      {"intent", draft.intent.toJson()},
                      {"created", now.toString(Qt::ISODateWithMs)},
                      {"expires", now.addSecs(120).toString(Qt::ISODateWithMs)},
                      {"steps", steps},
                      {"warnings", warnings}};
    plan.digest_ = publicationDigest(plan.document_);
    auto v = plan.validate();
    return v ? Result<NetworkChangePlan>::success(plan) : Result<NetworkChangePlan>::failure(v.error());
}
Status NetworkChangePlan::validate(bool fresh) const {
    if (document_.value("type") != "network-change-plan-v1" || !validDigest(digest_) ||
        publicationDigest(document_) != digest_ || id().isNull() || publicationId().isNull() ||
        !document_.value("purpose").isDouble() || document_.value("purpose").toInt(-1) < 0 ||
        document_.value("purpose").toInt(-1) > 1 || !document_.value("steps").isArray() ||
        document_.value("steps").toArray().isEmpty() || document_.value("steps").toArray().size() > 512 ||
        QJsonDocument(document_).toJson(QJsonDocument::Compact).size() > 2 * 1024 * 1024 ||
        !document_.value("warnings").isArray() || document_.value("warnings").toArray().size() > 128)
        return Status::failure(invalid());
    auto intent = ServicePublishIntent::fromJson(document_.value("intent").toObject());
    if (!intent || intent.value().id != publicationId())
        return Status::failure(invalid());
    auto created = QDateTime::fromString(document_.value("created").toString(), Qt::ISODateWithMs);
    auto expires = expiresAt();
    auto now = QDateTime::currentDateTimeUtc();
    if (!created.isValid() || !expires.isValid() || created.msecsTo(expires) != 120000 ||
        (fresh && (created > now || expires <= now)))
        return Status::failure(invalid());
    QSet<QUuid> ids;
    QSet<QString> resources;
    for (const auto &j : document_.value("steps").toArray()) {
        auto p = PreparedChangeStep::fromJson(j.toObject());
        if (!p || p.value().setting.ownerId != publicationId() ||
            p.value().setting.operation != (purpose() == ChangePurpose::Publish ? "create" : "delete") ||
            ids.contains(p.value().setting.id))
            return Status::failure(invalid());
        auto key = p.value().target.deviceId.toString() + "/" + p.value().nativeResourceId;
        if (resources.contains(key))
            return Status::failure(invalid());
        ids << p.value().setting.id;
        resources << key;
        if (fresh)
            for (const auto &e : p.value().evidence)
                if (e.freshness() != Freshness::Fresh)
                    return Status::failure(invalid());
    }
    return success();
}
Result<NetworkChangePlan> NetworkChangePlan::fromJson(const QJsonObject &o) {
    NetworkChangePlan p;
    p.document_ = o;
    p.digest_ = publicationDigest(o);
    auto v = p.validate(false);
    return v ? Result<NetworkChangePlan>::success(p) : Result<NetworkChangePlan>::failure(v.error());
}
QUuid NetworkChangePlan::id() const { return QUuid(document_.value("id").toString()); }
QUuid NetworkChangePlan::publicationId() const { return QUuid(document_.value("publication").toString()); }
ChangePurpose NetworkChangePlan::purpose() const {
    return ChangePurpose(document_.value("purpose").toInt(-1));
}
WorkspaceContext NetworkChangePlan::context() const {
    auto i = ServicePublishIntent::fromJson(document_.value("intent").toObject());
    return i ? i.value().context : WorkspaceContext{};
}
QVector<PreparedChangeStep> NetworkChangePlan::steps() const {
    QVector<PreparedChangeStep> out;
    for (const auto &j : document_.value("steps").toArray()) {
        auto p = PreparedChangeStep::fromJson(j.toObject());
        if (p)
            out << p.value();
    }
    return out;
}
QDateTime NetworkChangePlan::expiresAt() const {
    return QDateTime::fromString(document_.value("expires").toString(), Qt::ISODateWithMs);
}
} // namespace netraxis
