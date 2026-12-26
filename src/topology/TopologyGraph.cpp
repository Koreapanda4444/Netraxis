#include "TopologyGraph.h"
#include <QJsonDocument>
#include <QSet>
#include <cmath>
#include <algorithm>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "Invalid or inconsistent topology evidence graph.", false, "topology"};
}
bool text(const QString &s, int max = 1024) { return s.size() <= max && !s.contains(QChar::Null); }
QJsonArray proofs(const QVector<Evidence> &items) {
    QJsonArray a;
    for (const auto &e : items)
        a << e.toJson();
    return a;
}
Result<QVector<Evidence>> proofs(const QJsonValue &v) {
    if (!v.isArray() || v.toArray().size() > 16)
        return Result<QVector<Evidence>>::failure(invalid());
    QVector<Evidence> out;
    for (const auto &j : v.toArray()) {
        if (!j.isObject())
            return Result<QVector<Evidence>>::failure(invalid());
        auto e = Evidence::fromJson(j.toObject());
        if (!e)
            return Result<QVector<Evidence>>::failure(e.error());
        out << e.value();
    }
    return Result<QVector<Evidence>>::success(out);
}
bool validProofs(const QVector<Evidence> &p) {
    if (p.isEmpty() || p.size() > 16)
        return false;
    for (const auto &e : p)
        if (!e.validate())
            return false;
    return true;
}
bool freshProofs(const QVector<Evidence> &p) {
    return !p.isEmpty() &&
           std::all_of(p.begin(), p.end(), [](const auto &e) { return e.freshness() == Freshness::Fresh; });
}
bool ordinal(const QJsonValue &v, int maximum) {
    return v.isDouble() && v.toDouble() == v.toInt(-1) && v.toInt(-1) >= 0 && v.toInt(-1) <= maximum;
}
} // namespace
QUuid topologyId(const QUuid &workspace, const QString &key) {
    return QUuid::createUuidV5(workspace, key.toUtf8());
}
QString topologyNodeName(TopologyNodeKind k) {
    static const QStringList names{"Host",         "Interface", "Gateway", "Router",  "Device",
                                   "Access point", "VPN",       "Service", "Internet"};
    return names.value(int(k), "Unknown");
}
QString topologyBasisName(TopologyBasis b) {
    return b == TopologyBasis::Confirmed  ? "Confirmed"
           : b == TopologyBasis::Inferred ? "Inferred"
                                          : "Configured";
}
Status TopologyAddress::validate() const {
    auto ip = IpAddress::parse(address);
    if (!ip || ip.value().text() != address || prefix < 0 || prefix > ip.value().bits() ||
        !QStringList{"local", "lan", "wan", "gateway", "external", "configured"}.contains(role))
        return Status::failure(invalid());
    return success();
}
QJsonObject TopologyAddress::toJson() const {
    return {{"address", address}, {"prefix", prefix}, {"role", role}};
}
Result<TopologyAddress> TopologyAddress::fromJson(const QJsonObject &o) {
    if (!o.value("address").isString() || !o.value("role").isString() || !ordinal(o.value("prefix"), 128))
        return Result<TopologyAddress>::failure(invalid());
    TopologyAddress v{o.value("address").toString(), o.value("prefix").toInt(), o.value("role").toString()};
    auto s = v.validate();
    return s ? Result<TopologyAddress>::success(v) : Result<TopologyAddress>::failure(s.error());
}
Status TopologyNode::validate() const {
    if (id.isNull() || subjectId.isNull() || int(kind) < 0 || int(kind) > 8 || label.isEmpty() ||
        !text(label) || !text(platform, 128) || !text(stableIdentity, 512) || addresses.size() > 256 ||
        !validProofs(evidence))
        return Status::failure(invalid());
    QSet<QString> unique;
    for (const auto &a : addresses) {
        if (!a.validate() || unique.contains(a.address + "/" + a.role))
            return Status::failure(invalid());
        unique << a.address + "/" + a.role;
    }
    return success();
}
bool TopologyNode::fresh() const { return freshProofs(evidence); }
QJsonObject TopologyNode::toJson() const {
    QJsonArray a;
    for (const auto &ip : addresses)
        a << ip.toJson();
    return {{"id", id.toString(QUuid::WithoutBraces)},
            {"subject", subjectId.toString(QUuid::WithoutBraces)},
            {"kind", int(kind)},
            {"label", label},
            {"platform", platform},
            {"identity", stableIdentity},
            {"addresses", a},
            {"evidence", proofs(evidence)}};
}
Result<TopologyNode> TopologyNode::fromJson(const QJsonObject &o) {
    if (!ordinal(o.value("kind"), 8) || !o.value("addresses").isArray() ||
        o.value("addresses").toArray().size() > 256)
        return Result<TopologyNode>::failure(invalid());
    for (auto key : {"id", "subject", "label", "platform", "identity"})
        if (!o.value(key).isString())
            return Result<TopologyNode>::failure(invalid());
    auto p = proofs(o.value("evidence"));
    if (!p)
        return Result<TopologyNode>::failure(p.error());
    TopologyNode v{QUuid(o.value("id").toString()),
                   QUuid(o.value("subject").toString()),
                   TopologyNodeKind(o.value("kind").toInt()),
                   o.value("label").toString(),
                   o.value("platform").toString(),
                   o.value("identity").toString(),
                   {},
                   p.value()};
    for (const auto &j : o.value("addresses").toArray()) {
        if (!j.isObject())
            return Result<TopologyNode>::failure(invalid());
        auto a = TopologyAddress::fromJson(j.toObject());
        if (!a)
            return Result<TopologyNode>::failure(a.error());
        v.addresses << a.value();
    }
    auto s = v.validate();
    return s ? Result<TopologyNode>::success(v) : Result<TopologyNode>::failure(s.error());
}
Status TopologyEdge::validate() const {
    if (id.isNull() || from.isNull() || to.isNull() || from == to || int(kind) < 0 || int(kind) > 7 ||
        int(basis) < 0 || int(basis) > 2 || reason.isEmpty() || !text(reason, 2048) || !validProofs(evidence))
        return Status::failure(invalid());
    if (basis == TopologyBasis::Confirmed &&
        !std::any_of(evidence.begin(), evidence.end(), [](const auto &e) {
            return e.kind == EvidenceKind::Observed || e.kind == EvidenceKind::DeviceReported;
        }))
        return Status::failure(invalid());
    if (basis == TopologyBasis::Confirmed && std::any_of(evidence.begin(), evidence.end(), [](const auto &e) {
            return e.kind == EvidenceKind::Inferred || e.kind == EvidenceKind::UserDefined;
        }))
        return Status::failure(invalid());
    return success();
}
bool TopologyEdge::confirmed() const { return basis == TopologyBasis::Confirmed && freshProofs(evidence); }
QJsonObject TopologyEdge::toJson() const {
    return {{"id", id.toString(QUuid::WithoutBraces)},
            {"from", from.toString(QUuid::WithoutBraces)},
            {"to", to.toString(QUuid::WithoutBraces)},
            {"kind", int(kind)},
            {"basis", int(basis)},
            {"reason", reason},
            {"evidence", proofs(evidence)}};
}
Result<TopologyEdge> TopologyEdge::fromJson(const QJsonObject &o) {
    if (!ordinal(o.value("kind"), 7) || !ordinal(o.value("basis"), 2))
        return Result<TopologyEdge>::failure(invalid());
    for (auto key : {"id", "from", "to", "reason"})
        if (!o.value(key).isString())
            return Result<TopologyEdge>::failure(invalid());
    auto p = proofs(o.value("evidence"));
    if (!p)
        return Result<TopologyEdge>::failure(p.error());
    TopologyEdge v{QUuid(o.value("id").toString()),
                   QUuid(o.value("from").toString()),
                   QUuid(o.value("to").toString()),
                   TopologyEdgeKind(o.value("kind").toInt()),
                   TopologyBasis(o.value("basis").toInt()),
                   o.value("reason").toString(),
                   p.value()};
    auto s = v.validate();
    return s ? Result<TopologyEdge>::success(v) : Result<TopologyEdge>::failure(s.error());
}
const TopologyNode *TopologyGraph::node(const QUuid &id) const {
    auto i = std::find_if(nodes.begin(), nodes.end(), [&](const auto &n) { return n.id == id; });
    return i == nodes.end() ? nullptr : &*i;
}
Status TopologyGraph::validate() const {
    if (id.isNull() || workspaceId.isNull() || environmentSignature.size() != 64 ||
        QByteArray::fromHex(environmentSignature).toHex() != environmentSignature || !networkGeneration ||
        !capturedAt.isValid() || nodes.size() > 2048 || edges.size() > 4096 || limitations.size() > 64)
        return Status::failure(invalid());
    for (const auto &s : limitations)
        if (!text(s, 2048))
            return Status::failure(invalid());
    QSet<QUuid> ids;
    for (const auto &n : nodes) {
        if (!n.validate() || ids.contains(n.id))
            return Status::failure(invalid());
        ids << n.id;
    }
    ids.clear();
    for (const auto &e : edges) {
        if (!e.validate() || !node(e.from) || !node(e.to) || ids.contains(e.id))
            return Status::failure(invalid());
        ids << e.id;
    }
    if (QJsonDocument(toJson()).toJson(QJsonDocument::Compact).size() > 4 * 1024 * 1024)
        return Status::failure(invalid());
    return success();
}
QJsonObject TopologyGraph::toJson() const {
    QJsonArray n, e;
    for (const auto &v : nodes)
        n << v.toJson();
    for (const auto &v : edges)
        e << v.toJson();
    return {{"type", "topology-v1"},
            {"id", id.toString(QUuid::WithoutBraces)},
            {"workspace", workspaceId.toString(QUuid::WithoutBraces)},
            {"network", QString::fromLatin1(environmentSignature)},
            {"generation", QString::number(networkGeneration)},
            {"captured_at", capturedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"nodes", n},
            {"edges", e},
            {"limitations", QJsonArray::fromStringList(limitations)}};
}
Result<TopologyGraph> TopologyGraph::fromJson(const QJsonObject &o) {
    if (o.value("type") != "topology-v1" || !o.value("nodes").isArray() ||
        o.value("nodes").toArray().size() > 2048 || !o.value("edges").isArray() ||
        o.value("edges").toArray().size() > 4096 || !o.value("limitations").isArray() ||
        o.value("limitations").toArray().size() > 64)
        return Result<TopologyGraph>::failure(invalid());
    bool ok = false;
    TopologyGraph g{QUuid(o.value("id").toString()),
                    QUuid(o.value("workspace").toString()),
                    o.value("network").toString().toLatin1(),
                    o.value("generation").toString().toULongLong(&ok),
                    QDateTime::fromString(o.value("captured_at").toString(), Qt::ISODateWithMs),
                    {},
                    {},
                    {}};
    if (!ok || !o.value("captured_at").toString().endsWith('Z'))
        return Result<TopologyGraph>::failure(invalid());
    for (const auto &j : o.value("nodes").toArray()) {
        auto n = TopologyNode::fromJson(j.toObject());
        if (!j.isObject() || !n)
            return Result<TopologyGraph>::failure(invalid());
        g.nodes << n.value();
    }
    for (const auto &j : o.value("edges").toArray()) {
        auto e = TopologyEdge::fromJson(j.toObject());
        if (!j.isObject() || !e)
            return Result<TopologyGraph>::failure(invalid());
        g.edges << e.value();
    }
    for (const auto &j : o.value("limitations").toArray()) {
        if (!j.isString())
            return Result<TopologyGraph>::failure(invalid());
        g.limitations << j.toString();
    }
    auto v = g.validate();
    return v ? Result<TopologyGraph>::success(g) : Result<TopologyGraph>::failure(v.error());
}
} // namespace netraxis
