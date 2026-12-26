#include "TopologyPage.h"
#include "topology/Ipv6Path.h"
#include "routers/OpenWrtData.h"
#include <QGraphicsView>
#include <QGraphicsRectItem>
#include <QGraphicsLineItem>
#include <QGraphicsTextItem>
#include <QPlainTextEdit>
#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QSplitter>
#include <QJsonDocument>
#include <chrono>
#include <algorithm>
namespace netraxis {
namespace {
bool same(const WorkspaceContext &a, const WorkspaceContext &b) {
    return a.workspaceId == b.workspaceId && a.generation == b.generation &&
           a.environmentSignature == b.environmentSignature;
}
class NodeItem : public QGraphicsRectItem {
  public:
    std::function<void()> moved;
    using QGraphicsRectItem::QGraphicsRectItem;
    QVariant itemChange(GraphicsItemChange c, const QVariant &v) override {
        auto r = QGraphicsRectItem::itemChange(c, v);
        if (c == ItemPositionHasChanged && moved)
            moved();
        return r;
    }
};
} // namespace
TopologyPage::TopologyPage(LanController &lan, RouterCoordinator &routers, QWidget *parent)
    : QWidget(parent), lan_(lan), routers_(routers) {
    auto *l = new QVBoxLayout(this);
    status_ = new QLabel;
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    l->addWidget(status_);
    auto *actions = new QHBoxLayout;
    auto *refreshButton = new QPushButton(tr("Refresh native graph"));
    auto *saveButton = new QPushButton(tr("Save graph snapshot"));
    auto *historyButton = new QPushButton(tr("Load history"));
    historyChoice_ = new QComboBox;
    actions->addWidget(refreshButton);
    actions->addWidget(saveButton);
    actions->addWidget(historyButton);
    actions->addWidget(historyChoice_, 1);
    l->addLayout(actions);
    auto *r = new QHBoxLayout;
    routerChoice_ = new QComboBox;
    auto *read = new QPushButton(tr("Read selected router topology"));
    r->addWidget(routerChoice_, 1);
    r->addWidget(read);
    l->addLayout(r);
    auto *p = new QHBoxLayout;
    observer_ = new QLineEdit;
    observer_->setPlaceholderText(tr("Explicit HTTPS observer returning one public IP"));
    auto *observe = new QPushButton(tr("Observe public IP"));
    p->addWidget(observer_, 1);
    p->addWidget(observe);
    l->addLayout(p);
    auto *d = new QHBoxLayout;
    destination_ = new QLineEdit;
    destination_->setPlaceholderText(tr("Numeric destination for route analysis"));
    auto *route = new QPushButton(tr("Select route"));
    d->addWidget(destination_, 1);
    d->addWidget(route);
    l->addLayout(d);
    auto *split = new QSplitter(Qt::Vertical);
    scene_ = new QGraphicsScene(this);
    view_ = new QGraphicsView(scene_);
    view_->setRenderHint(QPainter::Antialiasing);
    view_->setDragMode(QGraphicsView::ScrollHandDrag);
    details_ = new QPlainTextEdit;
    details_->setReadOnly(true);
    split->addWidget(view_);
    split->addWidget(details_);
    split->setStretchFactor(0, 3);
    l->addWidget(split, 1);
    connect(refreshButton, &QPushButton::clicked, this, [this] {
        emit platformRefreshRequested();
        refresh();
    });
    connect(saveButton, &QPushButton::clicked, this, &TopologyPage::save);
    connect(historyButton, &QPushButton::clicked, this, &TopologyPage::history);
    connect(read, &QPushButton::clicked, this, &TopologyPage::readRouter);
    connect(observe, &QPushButton::clicked, this, &TopologyPage::readPublic);
    connect(historyChoice_, &QComboBox::activated, this, [this](int i) {
        if (i >= 0 && i < history_.size())
            display(history_[i], true);
    });
    connect(route, &QPushButton::clicked, this, [this] {
        auto ip = IpAddress::parse(destination_->text().trimmed());
        if (!ip || !lan_.snapshot()) {
            details_->setPlainText(tr("Enter a numeric destination and refresh native observations."));
            return;
        }
        auto path = selectRoutePath(*lan_.snapshot(), ip.value());
        QString text = path.resolved() ? tr("Selected interface: %1\nSource: %2\n")
                                             .arg(path.selected->value.interfaceId.toString(),
                                                  path.source ? path.source->text() : "unresolved")
                                       : tr("Path unresolved\n");
        details_->setPlainText(text + path.limitations.join('\n'));
    });
    connect(scene_, &QGraphicsScene::selectionChanged, this, [this] {
        auto selected = scene_->selectedItems();
        if (!selected.isEmpty())
            details_->setPlainText(selected.first()->data(0).toString());
    });
    connect(&lan_, &LanController::changed, this, &TopologyPage::refresh);
    connect(&routers_, &RouterCoordinator::contextInvalidated, this, &TopologyPage::invalidate);
    connect(&routers_.tasks(), &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        auto context = lan_.context();
        if (id == publicJob_) {
            publicJob_ = 0;
            if (!result || !context || !publicContext_ || !same(context.value(), *publicContext_) ||
                !lan_.repository()) {
                status_->setText(result ? tr("Public observation discarded after a context change.")
                                        : result.error().message);
                return;
            }
            public_ = result.value().value<PublicIpObservation>();
            refresh();
            return;
        }
        if (!jobs_.contains(id))
            return;
        auto pending = jobs_.constFind(id).value();
        jobs_.remove(id);
        auto current = routers_.callFor(pending.first.profile.id);
        if (!current || capabilityCacheKey(current.value()).text() != pending.second || !context ||
            !same(context.value(), pending.first.workspace) || !lan_.repository())
            return;
        if (!result) {
            routers_.sessions().operationFailed(current.value(), result.error());
            status_->setText(result.error().message);
            return;
        }
        auto f = result.value().value<RouterTopologyFacts>();
        if (f.validate())
            facts_.insert(f.routerId, f);
        refresh();
    });
    refresh();
}
TopologyPage::~TopologyPage() {
    if (publicJob_)
        routers_.tasks().cancel(publicJob_);
    for (auto id : jobs_.keys())
        routers_.tasks().cancel(id);
}
void TopologyPage::invalidate() {
    if (publicJob_)
        routers_.tasks().cancel(publicJob_);
    publicJob_ = 0;
    for (auto id : jobs_.keys())
        routers_.tasks().cancel(id);
    jobs_.clear();
    facts_.clear();
    public_.reset();
    graph_.reset();
    scene_->clear();
    history_.clear();
    historyChoice_->clear();
    details_->clear();
    status_->setText(tr("Context invalidated. Refresh in the current workspace."));
    emit graphChanged();
}
void TopologyPage::refresh() {
    auto context = lan_.context();
    if (!context || !lan_.snapshot() || !lan_.repository()) {
        invalidate();
        return;
    }
    if (graph_ && (graph_->workspaceId != context.value().workspaceId ||
                   graph_->environmentSignature != context.value().environmentSignature ||
                   graph_->networkGeneration != context.value().generation)) {
        invalidate();
    }
    auto built = TopologyBuilder::host(context.value(), *lan_.snapshot());
    if (!built) {
        status_->setText(built.error().message);
        graph_.reset();
        emit graphChanged();
        return;
    }
    auto profiles = routers_.profiles();
    auto chosen = routerChoice_->currentData();
    routerChoice_->clear();
    if (profiles)
        for (const auto &p : profiles.value())
            routerChoice_->addItem(p.name, p.id);
    auto index = routerChoice_->findData(chosen);
    if (index >= 0)
        routerChoice_->setCurrentIndex(index);
    if (profiles) {
        auto v = TopologyBuilder::routers(built.value(), profiles.value());
        if (!v) {
            status_->setText(v.error().message);
            return;
        }
    }
    QVector<LanDeviceObservation> devices;
    if (lan_.collection() && same(lan_.collection()->context, context.value()))
        devices = lan_.collection()->devices;
    QVector<AccessPointRecord> aps;
    if (lan_.snapshot()->wifi.observations)
        for (const auto &w : *lan_.snapshot()->wifi.observations) {
            if (w.value.connected != true || w.evidence.freshness() != Freshness::Fresh)
                continue;
            AccessPointRecord ap;
            ap.id = topologyId(context.value().workspaceId,
                               "observed-ap/" + QString::fromLatin1(w.value.bssid.toHex()));
            ap.workspaceId = context.value().workspaceId;
            ap.bssid = w.value.bssid;
            ap.ssid = w.value.ssid;
            ap.evidence = w.evidence;
            if (ap.validate() &&
                std::none_of(aps.begin(), aps.end(), [&](const auto &a) { return a.bssid == ap.bssid; }))
                aps << ap;
        }
    auto v = TopologyBuilder::devices(built.value(), devices, aps);
    if (!v) {
        status_->setText(v.error().message);
        return;
    }
    if (lan_.snapshot()->wifi.observations && lan_.snapshot()->interfaces.observations)
        for (const auto &w : *lan_.snapshot()->wifi.observations) {
            if (w.value.connected != true || w.evidence.freshness() != Freshness::Fresh)
                continue;
            auto ap =
                std::find_if(aps.begin(), aps.end(), [&](const auto &a) { return a.bssid == w.value.bssid; });
            if (ap == aps.end())
                continue;
            for (const auto &i : *lan_.snapshot()->interfaces.observations)
                if (i.value.nativeId == w.value.nativeInterfaceId) {
                    TopologyEdge edge;
                    edge.id = topologyId(context.value().workspaceId, "association/" + i.value.id.toString());
                    edge.from = topologyId(context.value().workspaceId, "interface/" + i.value.id.toString());
                    edge.to = topologyId(context.value().workspaceId, "ap/" + ap->id.toString());
                    if (!built.value().node(edge.from) || !built.value().node(edge.to))
                        continue;
                    edge.kind = TopologyEdgeKind::Neighbor;
                    edge.basis = TopologyBasis::Confirmed;
                    edge.reason = "Native Wi-Fi association to the reported BSSID; mesh structure and "
                                  "Internet access are unverified.";
                    edge.evidence = {w.evidence};
                    built.value().edges << edge;
                }
        }
    for (auto it = facts_.begin(); it != facts_.end();)
        if (!it->validate())
            it = facts_.erase(it);
        else
            ++it;
    v = attachRouterRelationships(built.value(), routerFacts());
    if (!v) {
        status_->setText(v.error().message);
        return;
    }
    v = attachIpv6Paths(built.value(), *lan_.snapshot());
    if (!v) {
        status_->setText(v.error().message);
        return;
    }
    graph_ = built.value();
    display(*graph_);
    emit graphChanged();
}
void TopologyPage::display(const TopologyGraph &g, bool historic) {
    scene_->clear();
    QMap<QUuid, NodeItem *> nodes;
    int index = 0;
    for (const auto &n : g.nodes) {
        auto *item = new NodeItem(0, 0, 220, 72);
        scene_->addItem(item);
        item->setFlags(QGraphicsItem::ItemIsSelectable | QGraphicsItem::ItemIsMovable |
                       QGraphicsItem::ItemSendsGeometryChanges);
        item->setPos((index % 3) * 310, (index / 3) * 130);
        ++index;
        item->setBrush(n.fresh() ? QColor("#e6f1fa") : QColor("#eeeeee"));
        auto *text = new QGraphicsTextItem(topologyNodeName(n.kind) + "\n" + n.label.left(42), item);
        text->setTextWidth(210);
        item->setData(0, QString::fromUtf8(QJsonDocument(n.toJson()).toJson(QJsonDocument::Indented)));
        nodes.insert(n.id, item);
    }
    struct Line {
        NodeItem *a, *b;
        QGraphicsLineItem *line;
    };
    auto lines = std::make_shared<QVector<Line>>();
    for (const auto &e : g.edges) {
        auto *a = nodes.value(e.from);
        auto *b = nodes.value(e.to);
        if (!a || !b)
            continue;
        auto *line =
            scene_->addLine(QLineF(a->sceneBoundingRect().center(), b->sceneBoundingRect().center()),
                            QPen(e.confirmed() ? QColor("#237744") : QColor("#997622"), 2,
                                 e.basis == TopologyBasis::Confirmed ? Qt::SolidLine : Qt::DashLine));
        line->setZValue(-1);
        line->setFlag(QGraphicsItem::ItemIsSelectable);
        line->setData(0, QString::fromUtf8(QJsonDocument(e.toJson()).toJson(QJsonDocument::Indented)));
        line->setToolTip(topologyBasisName(e.basis) + ": " + e.reason.toHtmlEscaped());
        lines->append({a, b, line});
    }
    for (auto *n : nodes)
        n->moved = [lines] {
            for (const auto &line : *lines)
                line.line->setLine(
                    QLineF(line.a->sceneBoundingRect().center(), line.b->sceneBoundingRect().center()));
        };
    scene_->setSceneRect(scene_->itemsBoundingRect().adjusted(-60, -60, 60, 60));
    QStringList info = g.limitations;
    for (const auto &finding : historic ? QVector<DoubleNatFinding>{} : detectDoubleNat(g, routerFacts()))
        info << finding.explanation;
    auto context = lan_.context();
    if (!historic && context && !routerFacts().isEmpty()) {
        auto chain = traceRouterChain(g, routerFacts(), routerChoice_->currentData().toUuid());
        info += chain.uncertainties;
        info += assessCgnat(chain, context.value(), public_).reasons;
    }
    if (!historic && public_)
        info << ("Public observer: " + public_->address + " · " + public_->endpoint.toString() + " · " +
                 public_->evidence.observedAt.toString(Qt::ISODateWithMs));
    status_->setText(
        (historic ? tr("Historical snapshot — not a live path. ") : tr("Current evidence snapshot. ")) +
        tr("%1 nodes · %2 relationships · %3")
            .arg(g.nodes.size())
            .arg(g.edges.size())
            .arg(g.capturedAt.toString(Qt::ISODate)));
    details_->setPlainText(info.join('\n'));
}
void TopologyPage::readRouter() {
    auto id = routerChoice_->currentData().toUuid();
    auto call = routers_.callFor(id);
    if (!call) {
        status_->setText(call.error().message);
        return;
    }
    if (call.value().profile.adapterId != "openwrt") {
        status_->setText(
            tr("This adapter has no verified topology reader. No vendor endpoints are guessed."));
        return;
    }
    for (const auto &j : jobs_)
        if (j.first.profile.id == id)
            return;
    auto handle = routers_.registry().find(call.value().profile.adapterId);
    if (!handle) {
        status_->setText(handle.error().message);
        return;
    }
    auto submitted = routers_.tasks().submit(
        [call = call.value(), handle = handle.value()](const TaskContext &task) -> TaskResult {
            std::unique_lock<std::timed_mutex> lock(*handle.gate, std::defer_lock);
            while (!lock.try_lock_for(std::chrono::milliseconds(25))) {
                auto c = task.check();
                if (!c)
                    return TaskResult::failure(c.error());
            }
            auto identity = handle.adapter->identity(call, task);
            if (!identity)
                return TaskResult::failure(identity.error());
            auto interfaces = handle.adapter->read(call, "interfaces", task);
            if (!interfaces)
                return TaskResult::failure(interfaces.error());
            auto firewall = handle.adapter->read(call, "firewall", task);
            if (!firewall)
                return TaskResult::failure(firewall.error());
            auto facts = RouterTopologyFacts::openWrt(
                call.profile.id, identity.value().stableDeviceId, interfaces.value(), firewall.value(),
                openWrtEvidence(call, "network.interface.dump + uci.firewall.get"));
            return facts ? TaskResult::success(QVariant::fromValue(facts.value()))
                         : TaskResult::failure(facts.error());
        },
        15000);
    if (submitted) {
        jobs_.insert(submitted.value(), {call.value(), capabilityCacheKey(call.value()).text()});
        status_->setText(tr("Reading documented topology views from the selected router…"));
    } else
        status_->setText(submitted.error().message);
}
void TopologyPage::readPublic() {
    if (publicJob_)
        return;
    auto context = lan_.context();
    if (!context || !lan_.repository()) {
        status_->setText(tr("Select a current workspace."));
        return;
    }
    QUrl url(observer_->text().trimmed());
    auto valid = validatePublicIpEndpoint(url);
    if (!valid) {
        status_->setText(valid.error().message);
        return;
    }
    auto job = routers_.tasks().submit(
        [context = context.value(), url](const TaskContext &t) -> TaskResult {
            auto r = observePublicIp(context, url, t);
            return r ? TaskResult::success(QVariant::fromValue(r.value())) : TaskResult::failure(r.error());
        },
        10000);
    if (job) {
        publicJob_ = job.value();
        publicContext_ = context.value();
        status_->setText(tr("Contacting the explicitly selected public IP observer…"));
    } else
        status_->setText(job.error().message);
}
void TopologyPage::save() {
    auto context = lan_.context();
    if (!store_ || !graph_ || !context || !lan_.repository() ||
        graph_->workspaceId != context.value().workspaceId ||
        graph_->environmentSignature != context.value().environmentSignature ||
        graph_->networkGeneration != context.value().generation) {
        status_->setText(tr("Refresh a current graph before saving."));
        return;
    }
    auto copy = *graph_;
    copy.id = QUuid::createUuid();
    auto v = TopologyStore(*store_).save(copy);
    status_->setText(v ? tr("Graph evidence snapshot saved.") : v.error().message);
}
void TopologyPage::history() {
    auto context = lan_.context();
    if (!store_ || !context || !lan_.repository())
        return;
    auto h = TopologyStore(*store_).history(context.value().workspaceId);
    if (!h) {
        status_->setText(h.error().message);
        return;
    }
    history_ = h.value();
    historyChoice_->clear();
    for (const auto &g : history_)
        historyChoice_->addItem(g.capturedAt.toString(Qt::ISODate));
    if (!history_.isEmpty())
        display(history_.first(), true);
}
} // namespace netraxis
