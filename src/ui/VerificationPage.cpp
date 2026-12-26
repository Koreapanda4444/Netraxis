#include "VerificationPage.h"
#include "storage/CoreRepository.h"
#include "services/ServiceInventory.h"
#include <QComboBox>
#include <QLineEdit>
#include <QSpinBox>
#include <QDoubleSpinBox>
#include <QCheckBox>
#include <QTableWidget>
#include <QTreeWidget>
#include <QPlainTextEdit>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <QFormLayout>
#include <QTabWidget>
#include <QSignalBlocker>
#include <QJsonDocument>
#include <QRegularExpression>
namespace netraxis {
VerificationPage::VerificationPage(TaskManager &tasks, LanController &lan, QWidget *parent)
    : QWidget(parent), tasks_(tasks), lan_(lan) {
    auto *l = new QVBoxLayout(this);
    status_ = new QLabel(tr("Run bounded checks against one explicit target. An unsaved local session also "
                            "works when no network workspace is recognized."));
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    l->addWidget(status_);
    auto *f = new QFormLayout;
    workspace_ = new QComboBox;
    workspace_->setObjectName("diagnosticWorkspace");
    kind_ = new QComboBox;
    kind_->setObjectName("diagnosticKind");
    for (auto k : {ProbeKind::Tcp, ProbeKind::Udp, ProbeKind::Dns, ProbeKind::Rtt, ProbeKind::Gateway,
                   ProbeKind::ServiceLocal})
        kind_->addItem(k == ProbeKind::ServiceLocal ? tr("Selected service paths") : probeKindName(k),
                       int(k));
    target_ = new QLineEdit("127.0.0.1");
    target_->setObjectName("diagnosticTarget");
    target_->setMaxLength(253);
    port_ = new QSpinBox;
    port_->setObjectName("diagnosticPort");
    port_->setRange(1, 65535);
    port_->setValue(443);
    source_ = new QComboBox;
    resolver_ = new QLineEdit;
    resolver_->setMaxLength(128);
    resolver_->setPlaceholderText(tr("Empty: OS resolver; numeric server: direct UDP/53"));
    payload_ = new QLineEdit;
    payload_->setMaxLength(128);
    payload_->setPlaceholderText(tr("Optional UDP payload as hex, at most 64 bytes; payload is not saved"));
    timeout_ = new QSpinBox;
    timeout_->setRange(100, 5000);
    timeout_->setValue(1000);
    timeout_->setSuffix(" ms");
    samples_ = new QSpinBox;
    samples_->setRange(1, 8);
    samples_->setValue(4);
    ipv6_ = new QCheckBox(tr("IPv6 / AAAA output"));
    services_ = new QComboBox;
    services_->setObjectName("diagnosticService");
    f->addRow(tr("Record in workspace"), workspace_);
    f->addRow(tr("Check"), kind_);
    auto *endpoint = new QHBoxLayout;
    endpoint->addWidget(target_, 1);
    endpoint->addWidget(port_);
    endpoint->addWidget(ipv6_);
    f->addRow(tr("Target / port"), endpoint);
    f->addRow(tr("Source address"), source_);
    f->addRow(tr("DNS server"), resolver_);
    f->addRow(tr("UDP request"), payload_);
    f->addRow(tr("Local service"), services_);
    auto *timing = new QHBoxLayout;
    timing->addWidget(timeout_);
    timing->addWidget(new QLabel(tr("Echo samples")));
    timing->addWidget(samples_);
    timing->addStretch();
    f->addRow(tr("Limits"), timing);
    l->addLayout(f);
    auto *actions = new QHBoxLayout;
    run_ = new QPushButton(tr("Run diagnostics"));
    run_->setObjectName("diagnosticRun");
    cancel_ = new QPushButton(tr("Cancel"));
    auto *refresh = new QPushButton(tr("Refresh native data"));
    actions->addWidget(run_);
    actions->addWidget(cancel_);
    actions->addWidget(refresh);
    l->addLayout(actions);
    auto *historyRow = new QHBoxLayout;
    historyChoice_ = new QComboBox;
    auto *load = new QPushButton(tr("Load saved snapshot"));
    historyRow->addWidget(historyChoice_, 1);
    historyRow->addWidget(load);
    l->addLayout(historyRow);
    auto *tabs = new QTabWidget;
    results_ = new QTableWidget(0, 5);
    results_->setObjectName("diagnosticResults");
    results_->setHorizontalHeaderLabels(
        {tr("Check"), tr("Result"), tr("Target"), tr("Elapsed ms"), tr("Method")});
    results_->setSelectionBehavior(QAbstractItemView::SelectRows);
    results_->setSelectionMode(QAbstractItemView::SingleSelection);
    results_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    results_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    tabs->addTab(results_, tr("Results"));
    graph_ = new QTreeWidget;
    graph_->setHeaderLabels({tr("Dependency graph"), tr("Status / requirement")});
    tabs->addTab(graph_, tr("Dependencies"));
    explanation_ = new QPlainTextEdit;
    explanation_->setReadOnly(true);
    tabs->addTab(explanation_, tr("Findings"));
    evidence_ = new QPlainTextEdit;
    evidence_->setReadOnly(true);
    tabs->addTab(evidence_, tr("Evidence"));
    auto *assertionPage = new QWidget;
    auto *a = new QVBoxLayout(assertionPage);
    assertionTable_ = new QTableWidget(0, 4);
    assertionTable_->setHorizontalHeaderLabels(
        {tr("User assertion"), tr("Criterion"), tr("Target"), tr("Enabled")});
    assertionTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    assertionTable_->setSelectionMode(QAbstractItemView::SingleSelection);
    assertionTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    assertionTable_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    a->addWidget(assertionTable_);
    auto *af = new QFormLayout;
    assertionName_ = new QLineEdit;
    assertionName_->setObjectName("assertionName");
    assertionName_->setMaxLength(256);
    assertionKind_ = new QComboBox;
    for (int n = 0; n < 8; ++n)
        assertionKind_->addItem(assertionKindName(AssertionKind(n)), n);
    assertionTarget_ = new QLineEdit("127.0.0.1");
    assertionTarget_->setMaxLength(253);
    assertionResolver_ = new QLineEdit;
    assertionResolver_->setMaxLength(128);
    assertionResolver_->setPlaceholderText(tr("Optional direct DNS server"));
    assertionPort_ = new QSpinBox;
    assertionPort_->setRange(1, 65535);
    assertionPort_->setValue(443);
    assertionIpv6_ = new QCheckBox(tr("IPv6 / AAAA"));
    enabled_ = new QCheckBox(tr("Enabled"));
    enabled_->setChecked(true);
    limit_ = new QDoubleSpinBox;
    limit_->setRange(0, 60000);
    limit_->setDecimals(3);
    limit_->setValue(50);
    minimumSamples_ = new QSpinBox;
    minimumSamples_->setRange(1, 8);
    minimumSamples_->setValue(3);
    maximumAge_ = new QSpinBox;
    maximumAge_->setRange(1, 3600);
    maximumAge_->setValue(60);
    maximumAge_->setSuffix(" s");
    af->addRow(tr("Name"), assertionName_);
    af->addRow(tr("Criterion"), assertionKind_);
    auto *ae = new QHBoxLayout;
    ae->addWidget(assertionTarget_, 1);
    ae->addWidget(assertionPort_);
    ae->addWidget(assertionIpv6_);
    af->addRow(tr("Target / port"), ae);
    af->addRow(tr("DNS server"), assertionResolver_);
    auto *limits = new QHBoxLayout;
    limits->addWidget(limit_);
    limits->addWidget(new QLabel(tr("Min samples")));
    limits->addWidget(minimumSamples_);
    limits->addWidget(new QLabel(tr("Max age")));
    limits->addWidget(maximumAge_);
    limits->addWidget(enabled_);
    af->addRow(tr("Threshold"), limits);
    a->addLayout(af);
    auto *aa = new QHBoxLayout;
    auto *newAssertion = new QPushButton(tr("New"));
    auto *save = new QPushButton(tr("Save assertion"));
    save->setObjectName("assertionSave");
    auto *edit = new QPushButton(tr("Edit selected"));
    auto *remove = new QPushButton(tr("Delete selected"));
    runAssertion_ = new QPushButton(tr("Run selected assertion"));
    aa->addWidget(newAssertion);
    aa->addWidget(save);
    aa->addWidget(edit);
    aa->addWidget(remove);
    aa->addWidget(runAssertion_);
    a->addLayout(aa);
    tabs->addTab(assertionPage, tr("Assertions"));
    l->addWidget(tabs, 1);
    for (auto *combo : {workspace_, source_, services_, historyChoice_}) {
        combo->setMinimumContentsLength(14);
        combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    }
    connect(run_, &QPushButton::clicked, this, [this] { run(); });
    connect(runAssertion_, &QPushButton::clicked, this, [this] { run(true); });
    connect(cancel_, &QPushButton::clicked, this, &VerificationPage::invalidate);
    connect(refresh, &QPushButton::clicked, this, &VerificationPage::refreshRequested);
    connect(kind_, &QComboBox::currentIndexChanged, this, &VerificationPage::kindChanged);
    connect(workspace_, &QComboBox::currentIndexChanged, this, [this] {
        if (job_)
            invalidate();
        editing_ = {};
        refreshSaved();
    });
    connect(load, &QPushButton::clicked, this, [this] {
        auto id = historyChoice_->currentData().toUuid();
        for (const auto &r : history_)
            if (r.id == id) {
                showRun(r, true);
                break;
            }
    });
    connect(save, &QPushButton::clicked, this, &VerificationPage::saveAssertion);
    connect(edit, &QPushButton::clicked, this, &VerificationPage::editAssertion);
    connect(remove, &QPushButton::clicked, this, &VerificationPage::deleteAssertion);
    connect(newAssertion, &QPushButton::clicked, this, [this] {
        editing_ = {};
        assertionName_->clear();
    });
    connect(&tasks_, &TaskManager::finished, this, &VerificationPage::completed);
    connect(results_, &QTableWidget::itemSelectionChanged, this, [this] {
        int row = results_->currentRow();
        if (displayed_ && row >= 0 && row < displayed_->results.size())
            evidence_->setPlainText(QString::fromUtf8(
                QJsonDocument(displayed_->results[row].toJson()).toJson(QJsonDocument::Indented)));
    });
    connect(graph_, &QTreeWidget::itemSelectionChanged, this, [this] {
        if (!displayed_ || graph_->selectedItems().isEmpty())
            return;
        auto id = graph_->selectedItems().first()->data(0, Qt::UserRole).toUuid();
        for (const auto &r : displayed_->results)
            if (r.id == id)
                evidence_->setPlainText(
                    QString::fromUtf8(QJsonDocument(r.toJson()).toJson(QJsonDocument::Indented)));
    });
    connect(services_, &QComboBox::activated, this,
            [this] { requestedService_ = services_->currentData().toUuid(); });
    auto assertionFields = [this] {
        auto kind = AssertionKind(assertionKind_->currentData().toInt());
        bool statistic = kind >= AssertionKind::MaximumMeanRtt;
        limit_->setEnabled(statistic);
        limit_->setMaximum(kind == AssertionKind::MaximumLoss ? 100 : 60000);
        limit_->setSuffix(kind == AssertionKind::MaximumLoss ? " %" : " ms");
        minimumSamples_->setEnabled(statistic);
        assertionPort_->setEnabled(kind == AssertionKind::TcpConnect || kind == AssertionKind::UdpReply);
        assertionResolver_->setEnabled(kind == AssertionKind::DnsResolve);
    };
    connect(assertionKind_, &QComboBox::currentIndexChanged, this, assertionFields);
    assertionFields();
    kindChanged();
    cancel_->setEnabled(false);
}
VerificationPage::~VerificationPage() {
    if (alive_)
        alive_->store(false);
    if (job_)
        tasks_.cancel(job_);
}
void VerificationPage::setStore(SqliteStore *s) {
    store_ = s;
    reload();
}
void VerificationPage::observe(const PlatformSnapshot &s) {
    if (snapshot_ && job_ && diagnosticNetworkSignature(*snapshot_) != diagnosticNetworkSignature(s))
        invalidate();
    snapshot_ = s;
    refreshInputs();
}
void VerificationPage::invalidate() {
    if (alive_)
        alive_->store(false);
    if (job_)
        tasks_.cancel(job_);
    status_->setText(tr("Cancelled or context changed. Waiting for the worker; recorded partial results may "
                        "be available in history."));
}
void VerificationPage::reload() {
    auto selected = workspace_->currentData().toUuid();
    QSignalBlocker block(workspace_);
    workspace_->clear();
    workspace_->addItem(tr("Unsaved local diagnostic session"), QUuid{});
    if (store_) {
        auto records = CoreRepository(*store_).workspaces();
        if (records)
            for (const auto &w : records.value())
                workspace_->addItem(w.name, w.id);
    }
    auto current = lan_.context();
    if (selected.isNull() && current)
        selected = current.value().workspaceId;
    auto i = workspace_->findData(selected);
    if (i >= 0)
        workspace_->setCurrentIndex(i);
    refreshInputs();
    refreshSaved();
}
void VerificationPage::clearSavedData() {
    invalidate();
    displayed_.reset();
    results_->setRowCount(0);
    graph_->clear();
    explanation_->clear();
    evidence_->clear();
    editing_ = {};
    reload();
}
void VerificationPage::refreshInputs() {
    auto previous = source_->currentData();
    auto service = requestedService_.isNull() ? services_->currentData() : QVariant(requestedService_);
    QSignalBlocker a(source_), b(services_);
    source_->clear();
    source_->addItem(tr("OS-selected source; physical path unverified"), QJsonObject{});
    services_->clear();
    if (snapshot_) {
        if (snapshot_->interfaces.observations)
            for (const auto &i : *snapshot_->interfaces.observations)
                if (i.evidence.freshness() == Freshness::Fresh)
                    for (const auto &ip : i.value.addresses)
                        if (ip.address && !ip.address->native().isNull())
                            source_->addItem(i.value.name + " · " + ip.address->text(),
                                             QJsonObject{{"address", ip.address->text()},
                                                         {"interface", i.value.id.toString()}});
        auto inventory = buildServiceInventory(*snapshot_);
        if (inventory)
            for (const auto &s : inventory.value().services)
                services_->addItem(s.name, s.id);
    }
    auto p = source_->findData(previous);
    if (p >= 0)
        source_->setCurrentIndex(p);
    auto i = services_->findData(service);
    if (i >= 0)
        services_->setCurrentIndex(i);
    else if (!requestedService_.isNull())
        services_->setCurrentIndex(-1);
}
void VerificationPage::refreshSaved() {
    auto selected = historyChoice_->currentData().toUuid();
    historyChoice_->clear();
    history_.clear();
    assertions_.clear();
    assertionTable_->setRowCount(0);
    auto workspace = workspace_->currentData().toUuid();
    if (!store_ || workspace.isNull())
        return;
    auto h = DiagnosticStore(*store_).history(workspace);
    if (h) {
        history_ = h.value();
        for (const auto &r : history_)
            historyChoice_->addItem(r.completedAt.toString(Qt::ISODate) + " · " +
                                        r.metadata.value("contextMode").toString(),
                                    r.id);
    } else
        status_->setText(h.error().message);
    auto index = historyChoice_->findData(selected);
    if (index >= 0)
        historyChoice_->setCurrentIndex(index);
    auto records = AssertionStore(*store_).list(workspace);
    if (!records) {
        status_->setText(records.error().message);
        return;
    }
    assertions_ = records.value();
    assertionTable_->setRowCount(assertions_.size());
    int row = 0;
    for (const auto &a : assertions_) {
        auto *name = new QTableWidgetItem(a.name);
        name->setData(Qt::UserRole, a.id);
        assertionTable_->setItem(row, 0, name);
        assertionTable_->setItem(row, 1, new QTableWidgetItem(assertionKindName(a.kind)));
        assertionTable_->setItem(
            row, 2, new QTableWidgetItem(a.target + (a.port ? ":" + QString::number(a.port) : QString{})));
        assertionTable_->setItem(row++, 3, new QTableWidgetItem(a.enabled ? tr("Yes") : tr("No")));
    }
}
void VerificationPage::kindChanged() {
    auto kind = ProbeKind(kind_->currentData().toInt());
    bool service = kind == ProbeKind::ServiceLocal;
    target_->setEnabled(!service);
    port_->setEnabled(kind == ProbeKind::Tcp || kind == ProbeKind::Udp);
    resolver_->setEnabled(kind == ProbeKind::Dns);
    payload_->setEnabled(kind == ProbeKind::Udp || service);
    services_->setEnabled(service);
    samples_->setEnabled(kind == ProbeKind::Rtt);
}
void VerificationPage::selectService(const QUuid &id) {
    requestedService_ = id;
    auto kind = kind_->findData(int(ProbeKind::ServiceLocal));
    if (kind >= 0)
        kind_->setCurrentIndex(kind);
    refreshInputs();
    auto selected = services_->findData(id);
    if (selected >= 0)
        services_->setCurrentIndex(selected);
}
void VerificationPage::run(bool assertion) {
    if (job_)
        return;
    if (cooldown_.isValid() && cooldown_.elapsed() < 1000) {
        status_->setText(tr("Wait one second between diagnostic runs."));
        return;
    }
    DiagnosticRequest request;
    request.spec.context.workspaceId = workspace_->currentData().toUuid();
    request.saveHistory = store_ && !request.spec.context.workspaceId.isNull();
    if (request.spec.context.workspaceId.isNull())
        request.spec.context.workspaceId = QUuid::createUuid();
    request.spec.context.environmentSignature = QByteArray(64, '0');
    request.spec.context.generation = 1;
    request.spec.context.manual = true;
    auto current = lan_.context();
    if (current && current.value().workspaceId == request.spec.context.workspaceId) {
        request.spec.context = current.value();
        request.recognizedContext = true;
    }
    request.spec.kind = ProbeKind(kind_->currentData().toInt());
    request.spec.target = target_->text().trimmed();
    request.spec.port = quint16(port_->value());
    request.spec.timeoutMs = timeout_->value();
    request.spec.sampleCount = samples_->value();
    request.spec.ipv6 = ipv6_->isChecked();
    auto target = IpAddress::parse(request.spec.target);
    if (request.spec.kind != ProbeKind::Dns && target)
        request.spec.ipv6 = !target.value().isV4();
    request.spec.resolverAddress = resolver_->isEnabled() ? resolver_->text().trimmed() : QString{};
    auto source = source_->currentData().toJsonObject();
    request.spec.sourceAddress = source.value("address").toString();
    request.spec.interfaceId = QUuid(source.value("interface").toString());
    if (payload_->isEnabled() && !payload_->text().trimmed().isEmpty()) {
        auto bytes = payload_->text().trimmed();
        static const QRegularExpression hex("^(?:[0-9a-fA-F]{2}){1,64}$");
        if (!hex.match(bytes).hasMatch()) {
            status_->setText(tr("UDP payload must contain 1–64 complete hexadecimal bytes."));
            return;
        }
        request.spec.udpPayload = QByteArray::fromHex(bytes.toLatin1());
    }
    if (request.spec.kind == ProbeKind::Dns)
        request.spec.port = 53;
    if (request.spec.kind == ProbeKind::ServiceLocal)
        request.serviceId = services_->currentData().toUuid();
    if (assertion) {
        int row = assertionTable_->currentRow();
        if (row < 0 || row >= assertions_.size()) {
            status_->setText(tr("Select a saved assertion."));
            return;
        }
        request.assertion = assertions_[row];
        request.serviceId = {};
        if (!request.assertion->enabled) {
            status_->setText(tr("The selected assertion is disabled."));
            return;
        }
    } else if (request.spec.kind == ProbeKind::ServiceLocal && request.serviceId.isNull()) {
        status_->setText(tr("Select a current native listening service."));
        return;
    }
    if (request.saveHistory)
        request.databasePath = store_->path();
    request.alive = std::make_shared<std::atomic_bool>(true);
    alive_ = request.alive;
    savedRun_ = request.saveHistory;
    auto job = tasks_.submit(
        [request](const TaskContext &t) -> TaskResult {
            auto r = runDiagnostics(request, t);
            return r ? TaskResult::success(QVariant::fromValue(r.value())) : TaskResult::failure(r.error());
        },
        120000);
    if (!job) {
        status_->setText(job.error().message);
        return;
    }
    job_ = job.value();
    cooldown_.restart();
    run_->setEnabled(false);
    runAssertion_->setEnabled(false);
    cancel_->setEnabled(true);
    status_->setText(
        request.saveHistory
            ? tr("Running one bounded target; results will be saved in the selected workspace.")
            : tr("Running an unsaved local diagnostic session; this does not authorize network changes."));
}
void VerificationPage::completed(quint64 id, const TaskResult &r) {
    if (id != job_)
        return;
    job_ = 0;
    run_->setEnabled(true);
    runAssertion_->setEnabled(true);
    cancel_->setEnabled(false);
    refreshSaved();
    if (!r) {
        status_->setText(
            r.error().message +
            (savedRun_ ? tr(" Recorded partial results, if available, remain in history.") : QString{}));
        return;
    }
    showRun(r.value().value<DiagnosticRun>());
}
void VerificationPage::showRun(const DiagnosticRun &run, bool historical) {
    displayed_ = run;
    results_->setRowCount(run.results.size());
    graph_->clear();
    QMap<QUuid, QString> labels;
    for (const auto &r : run.results)
        labels.insert(QUuid(r.metrics.value("graphNode").toString()),
                      r.metrics.value("graphLabel").toString(probeKindName(r.kind)));
    int row = 0;
    for (const auto &r : run.results) {
        results_->setItem(row, 0, new QTableWidgetItem(probeKindName(r.kind)));
        results_->setItem(row, 1, new QTableWidgetItem(probeOutcomeName(r.outcome)));
        results_->setItem(
            row, 2, new QTableWidgetItem(r.target + (r.port ? ":" + QString::number(r.port) : QString{})));
        results_->setItem(row, 3, new QTableWidgetItem(QString::number(r.elapsedMs, 'f', 2)));
        results_->setItem(row++, 4, new QTableWidgetItem(r.method));
        auto *item =
            new QTreeWidgetItem(graph_, {r.metrics.value("graphLabel").toString(probeKindName(r.kind)),
                                         probeOutcomeName(r.outcome)});
        item->setData(0, Qt::UserRole, r.id);
        for (const auto &j : r.metrics.value("dependencies").toArray()) {
            auto d = j.toObject();
            new QTreeWidgetItem(
                item, {tr("Requires: ") +
                           labels.value(QUuid(d.value("node").toString()), d.value("node").toString()),
                       d.value("policy").toInt() == 0 ? tr("Must pass") : tr("May remain inconclusive")});
        }
    }
    graph_->expandAll();
    QStringList findings;
    for (const auto &f : explainDiagnostics(run))
        findings << diagnosisCertaintyName(f.certainty) + " · " + f.title + "\n" + f.explanation;
    for (const auto &j : run.assertionResults) {
        auto o = j.toObject();
        auto a = NetworkAssertion::fromJson(o.value("assertion").toObject());
        int state = o.value("state").toInt(-1);
        if (a && state >= 0 && state <= 4)
            findings << tr("Assertion snapshot: ") + a.value().name + " · " +
                            assertionStateName(AssertionState(state)) + "\n" +
                            o.value("explanation").toString();
        else
            findings << tr("An assertion snapshot is malformed; no pass state is accepted.");
    }
    explanation_->setPlainText(findings.join("\n\n"));
    evidence_->setPlainText(QString::fromUtf8(QJsonDocument(run.toJson()).toJson(QJsonDocument::Indented)));
    status_->setText(
        (historical ? tr("Saved historical snapshot · ") : tr("Completed diagnostic snapshot · ")) +
        run.completedAt.toString(Qt::ISODate) + " · " + run.metadata.value("contextMode").toString() +
        tr(". Observations apply to the recorded time and method."));
}
void VerificationPage::saveAssertion() {
    auto workspace = workspace_->currentData().toUuid();
    if (!store_ || workspace.isNull()) {
        status_->setText(tr("Choose a saved workspace to store an assertion."));
        return;
    }
    NetworkAssertion a;
    if (!editing_.isNull())
        a.id = editing_;
    a.workspaceId = workspace;
    a.name = assertionName_->text().trimmed();
    a.target = assertionTarget_->text().trimmed();
    a.resolverAddress = assertionResolver_->isEnabled() ? assertionResolver_->text().trimmed() : QString{};
    a.kind = AssertionKind(assertionKind_->currentData().toInt());
    a.port = assertionPort_->isEnabled() ? quint16(assertionPort_->value()) : 0;
    a.ipv6 = assertionIpv6_->isChecked();
    auto ip = IpAddress::parse(a.target);
    if (a.kind != AssertionKind::DnsResolve && ip)
        a.ipv6 = !ip.value().isV4();
    a.enabled = enabled_->isChecked();
    a.limit = limit_->value();
    a.minimumSamples = minimumSamples_->value();
    a.maximumAgeSeconds = maximumAge_->value();
    a.definition.id = QUuid::createUuid();
    a.definition.subjectId = a.id;
    a.definition.kind = EvidenceKind::UserDefined;
    a.definition.source = "User assertion editor";
    a.definition.authority = "Selected workspace";
    a.definition.observedAt = QDateTime::currentDateTimeUtc();
    a.definition.capability = Availability::Unknown;
    auto saved = AssertionStore(*store_).save(a);
    if (!saved) {
        status_->setText(saved.error().message);
        return;
    }
    editing_ = a.id;
    refreshSaved();
    status_->setText(tr("User-defined assertion saved. No network probe was sent."));
}
void VerificationPage::editAssertion() {
    int row = assertionTable_->currentRow();
    if (row < 0 || row >= assertions_.size())
        return;
    const auto &a = assertions_[row];
    editing_ = a.id;
    assertionName_->setText(a.name);
    assertionTarget_->setText(a.target);
    assertionResolver_->setText(a.resolverAddress);
    assertionPort_->setValue(a.port ? a.port : 443);
    assertionIpv6_->setChecked(a.ipv6);
    enabled_->setChecked(a.enabled);
    assertionKind_->setCurrentIndex(assertionKind_->findData(int(a.kind)));
    limit_->setValue(a.limit);
    minimumSamples_->setValue(a.minimumSamples);
    maximumAge_->setValue(a.maximumAgeSeconds);
}
void VerificationPage::deleteAssertion() {
    int row = assertionTable_->currentRow();
    if (!store_ || row < 0 || row >= assertions_.size())
        return;
    auto removed = AssertionStore(*store_).remove(workspace_->currentData().toUuid(), assertions_[row].id);
    if (!removed) {
        status_->setText(removed.error().message);
        return;
    }
    editing_ = {};
    refreshSaved();
    status_->setText(tr("Assertion definition deleted; historical evaluation snapshots are preserved."));
}
} // namespace netraxis
