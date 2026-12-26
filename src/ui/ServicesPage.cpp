#include "ServicesPage.h"
#include "ChangeReview.h"
#include <QTableWidget>
#include <QHeaderView>
#include <QComboBox>
#include <QSpinBox>
#include <QLineEdit>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QFormLayout>
#include <QSignalBlocker>
#include <QJsonDocument>
namespace netraxis {
namespace {
QString stateName(PublicationState s) {
    static const QStringList names{
        "Preparing", "Partially configured",      "Configured; external ingress unverified", "Closing",
        "Closed",    "Uncertain; inspect journal"};
    return names.value(int(s), "Unknown");
}
QString runName(ChangeRunState s) {
    static const QStringList names{
        "Blocked",   "Running or interrupted", "Configuration verified", "Partially applied",
        "Uncertain", "Recovery verified",      "Recovery incomplete"};
    return names.value(int(s), "Unknown");
}
QString reachName(ReachabilityState s) {
    return s == ReachabilityState::Blocked    ? "Blocked"
           : s == ReachabilityState::Eligible ? "Probe candidate"
           : s == ReachabilityState::Verified ? "Verified"
                                              : "Unverified";
}
} // namespace
ServicesPage::ServicesPage(TopologyPage &topology, QWidget *parent) : QWidget(parent), topology_(topology) {
    auto *l = new QVBoxLayout(this);
    status_ = new QLabel(tr("Refresh native observations to inventory listeners. Publication always requires "
                            "a concrete preview and explicit approval."));
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    l->addWidget(status_);
    inventory_ = new QTableWidget(0, 5);
    inventory_->setHorizontalHeaderLabels(
        {tr("Service / process"), tr("Listeners"), tr("Local"), tr("LAN"), tr("Attribution")});
    inventory_->setSelectionBehavior(QAbstractItemView::SelectRows);
    inventory_->setSelectionMode(QAbstractItemView::SingleSelection);
    inventory_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    inventory_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    l->addWidget(inventory_, 2);
    auto *form = new QFormLayout;
    bindings_ = new QComboBox;
    scope_ = new QComboBox;
    scope_->addItem(tr("LAN peers only"), int(ServicePathScope::Lan));
    scope_->addItem(tr("Internet; independent external verification required"),
                    int(ServicePathScope::Internet));
    router_ = new QComboBox;
    external_ = new QSpinBox;
    external_->setRange(1, 65535);
    peers_ = new QLineEdit;
    peers_->setPlaceholderText(tr("Explicit source prefixes, comma separated"));
    form->addRow(tr("Listener / local target"), bindings_);
    form->addRow(tr("Publication scope"), scope_);
    form->addRow(tr("First managed router"), router_);
    form->addRow(tr("External / LAN port"), external_);
    form->addRow(tr("Allowed source prefixes"), peers_);
    l->addLayout(form);
    auto *actions = new QHBoxLayout;
    publish_ = new QPushButton(tr("Prepare Publish"));
    auto *refreshButton = new QPushButton(tr("Refresh inventory"));
    stop_ = new QPushButton(tr("Stop and preserve journal"));
    actions->addWidget(publish_);
    actions->addWidget(refreshButton);
    auto *verify = new QPushButton(tr("Verify selected service paths"));
    actions->addWidget(verify);
    connect(verify, &QPushButton::clicked, this, [this] {
        if (const auto *service = selectedService())
            emit verifyRequested(service->id);
    });
    actions->addWidget(stop_);
    l->addLayout(actions);
    auto *owned = new QHBoxLayout;
    managed_ = new QComboBox;
    close_ = new QPushButton(tr("Prepare Close"));
    owned->addWidget(managed_, 1);
    owned->addWidget(close_);
    l->addLayout(owned);
    auto *historyRow = new QHBoxLayout;
    history_ = new QComboBox;
    recover_ = new QPushButton(tr("Prepare journal recovery"));
    historyRow->addWidget(history_, 1);
    historyRow->addWidget(recover_);
    l->addLayout(historyRow);
    for (auto *choice : {bindings_, router_, managed_, history_}) {
        choice->setMinimumContentsLength(12);
        choice->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    }
    details_ = new QPlainTextEdit;
    details_->setReadOnly(true);
    l->addWidget(details_, 1);
    connect(refreshButton, &QPushButton::clicked, this, [this] {
        emit topology_.platformRefreshRequested();
        refresh();
    });
    connect(inventory_, &QTableWidget::itemSelectionChanged, this, &ServicesPage::bindings);
    connect(bindings_, &QComboBox::currentIndexChanged, this, &ServicesPage::defaults);
    connect(scope_, &QComboBox::currentIndexChanged, this, &ServicesPage::defaults);
    connect(publish_, &QPushButton::clicked, this, [this] { prepare(ServiceWorkflowMode::Publish); });
    connect(close_, &QPushButton::clicked, this, [this] { prepare(ServiceWorkflowMode::Close); });
    connect(recover_, &QPushButton::clicked, this, [this] { prepare(ServiceWorkflowMode::Recover); });
    connect(history_, &QComboBox::activated, this, [this] { historyDetail(); });
    connect(stop_, &QPushButton::clicked, this, [this] {
        if (alive_)
            alive_->store(false);
        if (job_)
            topology_.routers().tasks().cancel(job_);
        status_->setText(
            tr("Stopping. Waiting for the worker and durable journal before allowing another action…"));
    });
    connect(&topology_, &TopologyPage::graphChanged, this, &ServicesPage::refresh);
    connect(&topology_.routers(), &RouterCoordinator::contextInvalidated, this, &ServicesPage::invalidate);
    connect(&topology_.routers().tasks(), &TaskManager::finished, this, &ServicesPage::completed);
    refresh();
}
ServicesPage::~ServicesPage() {
    if (alive_)
        alive_->store(false);
    if (job_)
        topology_.routers().tasks().cancel(job_);
}
void ServicesPage::setStore(SqliteStore *s) {
    store_ = s;
    refresh();
}
void ServicesPage::invalidate() {
    if (alive_)
        alive_->store(false);
    if (job_)
        topology_.routers().tasks().cancel(job_);
    context_.reset();
    services_.clear();
    published_.clear();
    journals_.clear();
    if (!reviewing_) {
        inventory_->setRowCount(0);
        bindings_->clear();
        managed_->clear();
        history_->clear();
        details_->clear();
    }
    status_->setText(tr("Network or authorization changed. Active work is stopping; its persistent journal "
                        "remains available."));
    publish_->setEnabled(false);
    close_->setEnabled(false);
    recover_->setEnabled(false);
    emit busyChanged(busy());
}
const ListeningService *ServicesPage::selectedService() const {
    auto row = inventory_->currentRow();
    if (row < 0 || !inventory_->item(row, 0))
        return nullptr;
    auto id = inventory_->item(row, 0)->data(Qt::UserRole).toUuid();
    for (const auto &s : services_)
        if (s.id == id)
            return &s;
    return nullptr;
}
void ServicesPage::refresh() {
    auto c = topology_.lan().context();
    if (!c || !topology_.lan().repository() || !topology_.lan().snapshot()) {
        invalidate();
        return;
    }
    if (context_ && !sameChangeContext(*context_, c.value()))
        invalidate();
    context_ = c.value();
    if (busy())
        return;
    auto selected = selectedService() ? selectedService()->id : QUuid{};
    auto inventory = buildServiceInventory(*topology_.lan().snapshot());
    if (!inventory) {
        status_->setText(inventory.error().message);
        services_.clear();
    } else
        services_ = inventory.value().services;
    QSignalBlocker block(inventory_);
    inventory_->setRowCount(services_.size());
    int row = 0, selectedRow = -1;
    for (const auto &s : services_) {
        QStringList listeners;
        bool visible = false;
        for (const auto &e : s.listeners) {
            listeners << (e.transport == Transport::Tcp ? "TCP " : "UDP ") + e.address + ":" +
                             QString::number(e.port);
            visible |= e.processVisible;
        }
        auto *name = new QTableWidgetItem(s.name);
        name->setData(Qt::UserRole, s.id);
        inventory_->setItem(row, 0, name);
        inventory_->setItem(row, 1, new QTableWidgetItem(listeners.join('\n')));
        inventory_->setItem(
            row, 2,
            new QTableWidgetItem(reachName(localServiceReachability(s, *topology_.lan().snapshot()).state)));
        inventory_->setItem(
            row, 3,
            new QTableWidgetItem(reachName(lanServiceReachability(s, *topology_.lan().snapshot()).state)));
        inventory_->setItem(row, 4,
                            new QTableWidgetItem(visible ? tr("Native process path observed")
                                                         : tr("Process path unavailable")));
        if (s.id == selected)
            selectedRow = row;
        ++row;
    }
    if (selectedRow >= 0)
        inventory_->selectRow(selectedRow);
    else if (!services_.isEmpty())
        inventory_->selectRow(0);
    bindings();
    auto routerId = router_->currentData();
    QSignalBlocker routerBlock(router_);
    router_->clear();
    auto profiles = topology_.routers().profiles();
    if (profiles)
        for (const auto &p : profiles.value())
            router_->addItem(p.name, p.id);
    auto routerIndex = router_->findData(routerId);
    if (routerIndex >= 0)
        router_->setCurrentIndex(routerIndex);
    if (store_) {
        auto selectedPublication = managed_->currentData();
        auto records = PublishedServiceStore(*store_).list(c.value().workspaceId);
        managed_->clear();
        published_ = records ? records.value() : QVector<PublishedService>{};
        for (const auto &p : published_)
            managed_->addItem(p.service.name + " · " + stateName(p.state), p.intent.id);
        auto selectedIndex = managed_->findData(selectedPublication);
        if (selectedIndex >= 0)
            managed_->setCurrentIndex(selectedIndex);
        auto selectedRun = history_->currentData();
        auto entries = SqliteChangeJournal(*store_, runtimeSession_).history(c.value().workspaceId, 100);
        journals_ = entries ? entries.value() : QVector<ChangeJournalEntry>{};
        history_->clear();
        for (const auto &e : journals_)
            history_->addItem(e.execution.startedAt.toString(Qt::ISODate) + " · " +
                                  runName(e.execution.state) + " · " +
                                  e.plan.id().toString(QUuid::WithoutBraces).left(8),
                              e.plan.id());
        auto runIndex = history_->findData(selectedRun);
        if (runIndex >= 0)
            history_->setCurrentIndex(runIndex);
        if (!records)
            details_->setPlainText(records.error().message);
        if (!entries)
            details_->setPlainText(entries.error().message);
    }
    publish_->setEnabled(store_ && selectedService() && !bindings_->currentData().isNull());
    close_->setEnabled(store_ && managed_->count());
    recover_->setEnabled(store_ && history_->count());
    stop_->setEnabled(false);
    status_->setText(tr("%1 services observed. Bindings and candidate firewall rules do not prove remote "
                        "access. Publication and Close affect owned resources only.")
                         .arg(services_.size()));
}
void ServicesPage::bindings() {
    QSignalBlocker block(bindings_);
    auto previous = bindings_->currentData();
    bindings_->clear();
    const auto *s = selectedService();
    if (!s || !topology_.lan().snapshot() || !topology_.lan().snapshot()->interfaces.observations)
        return;
    for (const auto &e : s->listeners) {
        if (!e.fresh() || e.binding == ListenerBinding::Loopback)
            continue;
        auto bound = IpAddress::parse(e.address);
        if (!bound)
            continue;
        for (const auto &n : *topology_.lan().snapshot()->interfaces.observations)
            if (n.value.operational == true && n.evidence.freshness() == Freshness::Fresh)
                for (const auto &a : n.value.addresses)
                    if (a.address && a.address->isV4() == bound.value().isV4() &&
                        !a.address->native().isLoopback() && !a.address->native().isLinkLocal() &&
                        !a.address->native().isNull() &&
                        (e.binding == ListenerBinding::Wildcard || a.address->text() == e.address)) {
                        QJsonObject data{{"endpoint", e.id.toString()},
                                         {"interface", n.value.id.toString()},
                                         {"address", a.address->text()},
                                         {"prefix", a.prefix},
                                         {"port", e.port}};
                        bindings_->addItem((e.transport == Transport::Tcp ? "TCP " : "UDP ") +
                                               a.address->text() + ":" + QString::number(e.port) + " · " +
                                               n.value.name,
                                           data);
                    }
    }
    auto index = bindings_->findData(previous);
    if (index >= 0)
        bindings_->setCurrentIndex(index);
    else if (bindings_->count())
        external_->setValue(bindings_->currentData().toJsonObject().value("port").toInt());
    defaults();
    if (s) {
        auto policy = linkServiceFirewall(*s, *topology_.lan().snapshot());
        QStringList detail = s->limitations;
        detail += localServiceReachability(*s, *topology_.lan().snapshot()).reasons;
        detail += lanServiceReachability(*s, *topology_.lan().snapshot()).reasons;
        for (const auto &candidate : policy.candidates)
            detail << "Candidate firewall rule: " + candidate.name + " · " + candidate.action + " · " +
                          candidate.unresolvedConditions.join("; ");
        details_->setPlainText(detail.join('\n'));
    }
}
void ServicesPage::defaults() {
    auto data = bindings_->currentData().toJsonObject();
    auto ip = IpAddress::parse(data.value("address").toString());
    if (!ip)
        return;
    QString peer;
    if (scope_->currentData().toInt() == int(ServicePathScope::Lan)) {
        auto subnet =
            IpSubnet::parse(ip.value().text() + "/" + QString::number(data.value("prefix").toInt()));
        if (subnet)
            peer = subnet.value().text();
        external_->setValue(data.value("port").toInt());
    } else
        peer = ip.value().isV4() ? "0.0.0.0/0" : "::/0";
    if (peers_->text().isEmpty() || peers_->text() == lastAutoPeers_)
        peers_->setText(peer);
    lastAutoPeers_ = peer;
    router_->setEnabled(scope_->currentData().toInt() == int(ServicePathScope::Internet));
}
Result<ServiceWorkflowRequest> ServicesPage::request(ServiceWorkflowMode mode) {
    auto context = topology_.lan().context();
    if (!context || !store_ || !topology_.lan().repository())
        return Result<ServiceWorkflowRequest>::failure(
            {ErrorCode::Conflict, "Select a current workspace and application database.", false,
             "services_ui"});
    ServiceWorkflowRequest r;
    r.mode = mode;
    r.databasePath = store_->path();
    r.runtimeSession = runtimeSession_;
    r.context = context.value();
    r.alive = std::make_shared<std::atomic_bool>(true);
    r.publicIp = topology_.publicObservation();
    QSet<QUuid> required;
    if (mode == ServiceWorkflowMode::Publish) {
        const auto *s = selectedService();
        if (!s)
            return Result<ServiceWorkflowRequest>::failure(
                {ErrorCode::InvalidInput, "Select a native listening service.", false, "services_ui"});
        auto binding = bindings_->currentData().toJsonObject();
        r.intent.id = QUuid::createUuid();
        r.intent.context = r.context;
        r.intent.serviceId = s->id;
        r.intent.endpointId = QUuid(binding.value("endpoint").toString());
        r.intent.interfaceId = QUuid(binding.value("interface").toString());
        r.intent.targetAddress = binding.value("address").toString();
        r.intent.firstRouterId = router_->currentData().toUuid();
        r.intent.scope = ServicePathScope(scope_->currentData().toInt());
        r.intent.externalPort = quint16(external_->value());
        for (const auto &e : s->listeners)
            if (e.id == r.intent.endpointId)
                r.intent.transport = e.transport;
        auto peers = peers_->text().split(',', Qt::SkipEmptyParts);
        if (peers.size() > 64)
            return Result<ServiceWorkflowRequest>::failure(
                {ErrorCode::InvalidInput, "Use at most 64 source prefixes.", false, "services_ui"});
        for (const auto &p : peers) {
            auto subnet = IpSubnet::parse(p.trimmed());
            if (!subnet)
                return Result<ServiceWorkflowRequest>::failure(subnet.error());
            r.intent.allowedPeers << subnet.value();
        }
        auto valid = r.intent.validateFor(*s);
        if (!valid)
            return Result<ServiceWorkflowRequest>::failure(valid.error());
        if (r.intent.scope == ServicePathScope::Internet)
            required << r.intent.firstRouterId;
    } else if (mode == ServiceWorkflowMode::Close) {
        r.publicationId = managed_->currentData().toUuid();
        auto publication = PublishedServiceStore(*store_).get(r.publicationId);
        if (!publication)
            return Result<ServiceWorkflowRequest>::failure(publication.error());
        for (const auto &receipt : publication.value().receipts)
            if (!receipt.removed && receipt.setting.kind != SettingKind::HostFirewall)
                required << receipt.setting.deviceId;
    } else {
        r.recoveryRunId = history_->currentData().toUuid();
        auto entry = SqliteChangeJournal(*store_, runtimeSession_).get(r.recoveryRunId);
        if (!entry)
            return Result<ServiceWorkflowRequest>::failure(entry.error());
        for (const auto &step : entry.value().plan.steps())
            if (step.setting.kind != SettingKind::HostFirewall)
                required << step.setting.deviceId;
    }
    auto profiles = topology_.routers().profiles();
    if (!profiles)
        return Result<ServiceWorkflowRequest>::failure(profiles.error());
    r.profiles = profiles.value();
    if (!(mode == ServiceWorkflowMode::Publish && r.intent.scope == ServicePathScope::Lan))
        for (const auto &p : profiles.value()) {
            auto call = topology_.routers().callFor(p.id);
            if (!call) {
                if (required.contains(p.id))
                    return Result<ServiceWorkflowRequest>::failure(call.error());
                continue;
            }
            if (p.adapterId != "openwrt") {
                if (required.contains(p.id))
                    return Result<ServiceWorkflowRequest>::failure(
                        {ErrorCode::Unsupported,
                         "The selected adapter has no verified publication execution contract.", false,
                         "services_ui"});
                continue;
            }
            auto handle = topology_.routers().registry().find(p.adapterId);
            if (!handle)
                return Result<ServiceWorkflowRequest>::failure(handle.error());
            r.routers.insert(p.id, {call.value(), handle.value()});
        }
    for (const auto &id : required)
        if (!id.isNull() && !r.routers.contains(id))
            return Result<ServiceWorkflowRequest>::failure(
                {ErrorCode::Conflict,
                 "A required router is not linked and authorized in the current LAN scope.", false,
                 "services_ui"});
    return Result<ServiceWorkflowRequest>::success(r);
}
void ServicesPage::prepare(ServiceWorkflowMode mode) {
    if (busy())
        return;
    auto r = request(mode);
    if (!r) {
        status_->setText(r.error().message);
        return;
    }
    alive_ = r.value().alive;
    auto job = topology_.routers().tasks().submit(
        [r = r.value()](const TaskContext &t) -> TaskResult {
            auto result = prepareServiceWorkflow(r, t);
            return result ? TaskResult::success(QVariant::fromValue(result.value()))
                          : TaskResult::failure(result.error());
        },
        120000);
    if (!job) {
        status_->setText(job.error().message);
        return;
    }
    job_ = job.value();
    executing_ = false;
    publish_->setEnabled(false);
    close_->setEnabled(false);
    recover_->setEnabled(false);
    stop_->setEnabled(true);
    status_->setText(
        tr("Preparing fresh targets, conflicts, ownership and a concrete before/after preview…"));
    emit busyChanged(true);
}
void ServicesPage::startExecution(const PreparedServiceWorkflow &p, const ChangeApproval &a) {
    auto job = topology_.routers().tasks().submit(
        [p, a](const TaskContext &t) -> TaskResult {
            auto r = executeServiceWorkflow(p, a, t);
            return r ? TaskResult::success(QVariant::fromValue(r.value())) : TaskResult::failure(r.error());
        },
        120000);
    if (!job) {
        emit busyChanged(false);
        refresh();
        status_->setText(job.error().message);
        return;
    }
    job_ = job.value();
    executing_ = true;
    stop_->setEnabled(true);
    status_->setText(tr("Executing approved steps with durable journaling and configuration readback…"));
    emit busyChanged(true);
}
void ServicesPage::completed(quint64 id, const TaskResult &r) {
    if (id != job_)
        return;
    job_ = 0;
    stop_->setEnabled(false);
    auto current = topology_.lan().context();
    bool valid = alive_ && alive_->load() && current && context_ &&
                 sameChangeContext(*context_, current.value()) && topology_.lan().repository();
    if (!r || !valid) {
        emit busyChanged(false);
        refresh();
        status_->setText(r ? tr("Context changed; inspect the persistent journal for the settled result.")
                           : r.error().message);
        return;
    }
    if (executing_) {
        auto run = r.value().value<ChangeExecution>();
        emit busyChanged(false);
        refresh();
        QString text = runName(run.state);
        if (run.error)
            text += "\n" + run.error->message;
        for (const auto &s : run.steps)
            text += "\n" + QString::number(s.ordinal + 1) + " · state " + QString::number(int(s.state)) +
                    (s.error ? " · " + s.error->message : QString{});
        details_->setPlainText(text);
        status_->setText(text.section('\n', 0, 0));
        return;
    }
    auto prepared = r.value().value<PreparedServiceWorkflow>();
    if (!prepared.plan) {
        emit busyChanged(false);
        refresh();
        details_->setPlainText(prepared.messages.join('\n'));
        status_->setText(
            prepared.reconciled
                ? tr("Original configuration verified; journal reconciled without network mutations.")
                : tr("Publication is blocked or unsupported. Review the reasons below."));
        return;
    }
    reviewing_ = true;
    emit busyChanged(true);
    auto approval = reviewNetworkChange(this, *prepared.plan, prepared.preflight);
    reviewing_ = false;
    if (approval)
        startExecution(prepared, approval.value());
    else {
        emit busyChanged(false);
        refresh();
        status_->setText(approval.error().message);
    }
}
void ServicesPage::historyDetail() {
    auto id = history_->currentData().toUuid();
    for (const auto &e : journals_)
        if (e.plan.id() == id) {
            QString text = runName(e.execution.state) + "\n";
            if (e.execution.error)
                text += e.execution.error->message + "\n";
            for (const auto &s : e.execution.steps)
                text += QString::number(s.ordinal + 1) + " · " + s.stepId.toString() + " · state " +
                        QString::number(int(s.state)) + (s.error ? " · " + s.error->message : QString{}) +
                        "\n";
            text += "\nImmutable plan and recorded evidence:\n" +
                    QString::fromUtf8(QJsonDocument(e.plan.toJson()).toJson(QJsonDocument::Indented));
            details_->setPlainText(text);
        }
}
} // namespace netraxis
