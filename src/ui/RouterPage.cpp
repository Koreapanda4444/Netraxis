#include "RouterPage.h"
#include "IpTimeSupportPage.h"
#include <QComboBox>
#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLineEdit>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTabWidget>
#include <QVBoxLayout>
namespace netraxis {
namespace {
QLabel *label() {
    auto *value = new QLabel;
    value->setTextFormat(Qt::PlainText);
    value->setWordWrap(true);
    return value;
}
QTableWidget *table(const QStringList &headers) {
    auto *value = new QTableWidget(0, int(headers.size()));
    value->setHorizontalHeaderLabels(headers);
    value->setEditTriggers(QAbstractItemView::NoEditTriggers);
    value->setSelectionMode(QAbstractItemView::SingleSelection);
    value->setSelectionBehavior(QAbstractItemView::SelectRows);
    value->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    value->horizontalHeader()->setMaximumSectionSize(360);
    value->verticalHeader()->hide();
    return value;
}
void row(QTableWidget *table, const QStringList &values, const QUuid &id = {}) {
    int r = table->rowCount();
    table->insertRow(r);
    for (int c = 0; c < values.size(); ++c) {
        auto *item = new QTableWidgetItem(values[c]);
        item->setToolTip("<qt>" + values[c].toHtmlEscaped() + "</qt>");
        item->setData(Qt::UserRole, id);
        table->setItem(r, c, item);
    }
}
QString time(const QDateTime &date) {
    return date.isValid() ? date.toUTC().toString(Qt::ISODate) : "Never checked";
}
QString known(const QString &value) { return value.isEmpty() ? "Unverified" : value; }
} // namespace
RouterPage::RouterPage(RouterCoordinator &coordinator, QWidget *parent)
    : QWidget(parent), coordinator_(coordinator), authentication_(coordinator.tasks(), coordinator, this) {
    setObjectName("routerPage");
    auto *layout = new QVBoxLayout(this);
    message_ = label();
    layout->addWidget(message_);
    auto *help = label();
    help->setText(tr("Register routers here or link profiles in Workspaces. Authorize their current subnet "
                     "in Devices. Diagnostics "
                     "query only the selected configured endpoint; no router configuration is changed."));
    layout->addWidget(help);
    routers_ = table(
        {tr("Router"), tr("Configured endpoint"), tr("Adapter"), tr("Last diagnostic"), tr("Checked (UTC)")});
    routers_->setObjectName("routerTable");
    routers_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    routers_->setMaximumHeight(170);
    layout->addWidget(routers_);
    auto *accountActions = new QHBoxLayout;
    for (const auto &title : {tr("Register router"), tr("Edit profile"), tr("Log in"), tr("Log out"),
                              tr("Forget saved password"), tr("Review connection identity")}) {
        auto *button = new QPushButton(title);
        accountActions->addWidget(button);
        connect(button, &QPushButton::clicked, this, [this, title] {
            if (title == tr("Register router"))
                editProfile(true);
            else if (title == tr("Edit profile"))
                editProfile(false);
            else if (title == tr("Log in"))
                login();
            else if (title == tr("Log out"))
                authentication_.logout(selectedId());
            else if (title == tr("Forget saved password"))
                authentication_.forget(selectedId());
            else if (auto *repository = coordinator_.repository()) {
                auto profiles = coordinator_.profiles();
                if (profiles)
                    for (const auto &profile : profiles.value())
                        if (profile.id == selectedId()) {
                            if (!profile.credentialRef.isEmpty()) {
                                message_->setText(tr("Forget the saved password before replacing the "
                                                     "approved device identity."));
                                return;
                            }
                            if (QMessageBox::question(this, tr("Review connection identity"),
                                                      tr("Forget the previously approved device identity? "
                                                         "The next explicit login will require normal TLS "
                                                         "verification and record the current peer.")) ==
                                QMessageBox::Yes) {
                                repository->forgetRouterBinding(profile.id);
                                coordinator_.invalidate(profile.id);
                            }
                        }
            }
        });
    }
    layout->addLayout(accountActions);
    session_ = label();
    gateway_ = label();
    gateway_->setObjectName("routerGateway");
    layout->addWidget(gateway_);
    session_->setObjectName("routerSession");
    layout->addWidget(session_);
    connect(&authentication_, &RouterAuthentication::changed, this, [this] {
        reload();
        message_->setText(authentication_.message());
    });
    auto *actions = new QHBoxLayout;
    adapters_ = new QComboBox;
    adapters_->setObjectName("routerAdapter");
    auto *selectAdapter = new QPushButton(tr("Use adapter"));
    auto *load = new QPushButton(tr("Load trusted adapter…"));
    auto *diagnose = new QPushButton(tr("Refresh capabilities / diagnose"));
    diagnose->setObjectName("diagnoseRouter");
    auto *cancel = new QPushButton(tr("Cancel"));
    actions->addWidget(adapters_, 1);
    actions->addWidget(selectAdapter);
    actions->addWidget(load);
    layout->addLayout(actions);
    auto *diagnosticActions = new QHBoxLayout;
    diagnosticActions->addWidget(diagnose);
    diagnosticActions->addWidget(cancel);
    diagnosticActions->addStretch();
    layout->addLayout(diagnosticActions);
    auto *tabs = new QTabWidget;
    layout->addWidget(tabs, 1);
    data_ = new RouterDataPage(coordinator_, this);
    mappings_ = new PortMappingPage(coordinator_, this);
    auto *detail = new QWidget;
    auto *detailLayout = new QVBoxLayout(detail);
    identity_ = label();
    identity_->setObjectName("routerIdentity");
    health_ = label();
    health_->setObjectName("routerHealth");
    detailLayout->addWidget(identity_);
    detailLayout->addWidget(health_);
    capabilities_ = table({tr("Feature"), tr("Read"), tr("Write"), tr("Availability"), tr("Verification"),
                           tr("Requirements / limits"), tr("Evidence source"), tr("Observed (UTC)")});
    capabilities_->setObjectName("routerCapabilities");
    detailLayout->addWidget(capabilities_);
    tabs->addTab(detail, tr("Identity and capabilities"));
    controls_ = new RouterControls;
    connect(controls_, &RouterControls::draftValidated, data_, &RouterDataPage::preview);
    controls_->setContextResolver([this] { return coordinator_.callFor(selectedId()); });
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setWidget(controls_);
    tabs->addTab(scroll, tr("Settings drafts"));
    tabs->addTab(data_, tr("OpenWrt device data"));
    tabs->addTab(mappings_, tr("Gateway port mappings"));
    tabs->addTab(new IpTimeSupportPage(this), tr("ipTIME support matrix"));
    connect(&coordinator_, &RouterCoordinator::changed, this, &RouterPage::reload);
    connect(routers_, &QTableWidget::itemSelectionChanged, this, &RouterPage::selected);
    connect(diagnose, &QPushButton::clicked, this, [this] {
        if (!selectedId().isNull())
            coordinator_.diagnose(selectedId());
    });
    connect(cancel, &QPushButton::clicked, this, [this] {
        coordinator_.cancel(selectedId());
        authentication_.cancel(selectedId());
    });
    connect(selectAdapter, &QPushButton::clicked, this, [this] {
        if (selectedId().isNull())
            return;
        auto result = coordinator_.selectAdapter(selectedId(), adapters_->currentData().toString());
        if (!result)
            message_->setText(result.error().message);
    });
    connect(load, &QPushButton::clicked, this, [this] {
        auto path = QFileDialog::getOpenFileName(this, tr("Select a trusted Netraxis adapter library"), {},
                                                 tr("Native libraries (*.dll *.so *.dylib)"));
        if (path.isEmpty())
            return;
        auto choice =
            QMessageBox::question(this, tr("Load native adapter"),
                                  tr("This library executes native code with your application's permissions. "
                                     "Load it only if you trust its publisher. Continue?"));
        if (choice != QMessageBox::Yes)
            return;
        auto result = coordinator_.loadTrustedAdapter(path);
        if (!result)
            message_->setText(result.error().message);
    });
    reload();
}
QUuid RouterPage::selectedId() const {
    int r = routers_->currentRow();
    return r >= 0 && routers_->item(r, 0) ? routers_->item(r, 0)->data(Qt::UserRole).toUuid() : QUuid{};
}
void RouterPage::reload() {
    auto id = selectedId();
    QSignalBlocker blocker(routers_);
    routers_->setRowCount(0);
    auto profiles = coordinator_.profiles();
    if (profiles)
        for (const auto &profile : profiles.value()) {
            auto health = coordinator_.health(profile.id);
            auto name = profile.name;
            if (auto *repository = coordinator_.repository()) {
                auto preferences = repository->routerPreferences(profile.id);
                if (preferences && !preferences.value().alias.isEmpty())
                    name = preferences.value().alias + " (" + profile.name + ")";
            }
            row(routers_,
                {name, profile.endpoint.toDisplayString(), profile.adapterId,
                 health ? health->state.reason : tr("Unverified"),
                 health ? time(health->checkedAt) : tr("Never checked")},
                profile.id);
        }
    int selectedRow = -1;
    for (int r = 0; r < routers_->rowCount(); ++r)
        if (routers_->item(r, 0)->data(Qt::UserRole).toUuid() == id)
            selectedRow = r;
    if (selectedRow < 0 && routers_->rowCount() > 0)
        selectedRow = 0;
    if (selectedRow >= 0)
        routers_->selectRow(selectedRow);
    adapters_->clear();
    for (const auto &adapter : coordinator_.registry().candidates())
        adapters_->addItem(adapter.name + " (" + adapter.id + " " + adapter.version + ")", adapter.id);
    message_->setText(profiles ? coordinator_.message() : profiles.error().message);
    selected();
}
void RouterPage::selected() {
    auto id = selectedId();
    mappings_->setRouter(id);
    data_->setRouter(id);
    auto gateway = coordinator_.gateway(id);
    gateway_->setText(gateway ? tr("Native default gateway: %1 · Local address: %2 · Interface: %3\nSource: "
                                   "%4 · Observed: %5. Internet reachability remains unverified.")
                                    .arg(gateway.value().gateway.text(), gateway.value().source.text(),
                                         gateway.value().interfaceName, gateway.value().evidence.source,
                                         time(gateway.value().evidence.observedAt))
                              : gateway.error().message);
    auto session = coordinator_.sessions().view(id);
    if (auto *repository = coordinator_.repository()) {
        auto preferences = repository->routerPreferences(id);
        if (preferences && (!session.lastSynchronizedAt.isValid() ||
                            preferences.value().lastSynchronizedAt > session.lastSynchronizedAt))
            session.lastSynchronizedAt = preferences.value().lastSynchronizedAt;
    }
    session_->setText(tr("Session: %1 · Account: %2\nExpiry: %3 · Last synchronization: %4\n%5")
                          .arg(routerAuthStateName(session.state), session.principal, time(session.expiresAt),
                               time(session.lastSynchronizedAt), session.reason));
    capabilities_->setRowCount(0);
    if (id.isNull()) {
        identity_->setText(tr("No router is linked to the current workspace."));
        health_->clear();
        controls_->clear();
        shownReport_.clear();
        return;
    }
    auto profiles = coordinator_.profiles();
    QString adapterId;
    if (profiles)
        for (const auto &profile : profiles.value())
            if (profile.id == id)
                adapterId = profile.adapterId;
    auto adapterIndex = adapters_->findData(adapterId);
    if (adapterIndex >= 0)
        adapters_->setCurrentIndex(adapterIndex);
    auto report = coordinator_.report(id);
    auto health = coordinator_.health(id);
    auto call = coordinator_.callFor(id);
    if (!report) {
        identity_->setText(tr("Manufacturer: Unverified\nModel / firmware: Unverified\nProtocol: configured "
                              "profile only. Refresh to observe the endpoint."));
        health_->setText(health ? tr("Historical diagnostic: %1 · %2\n%3")
                                      .arg(health->state.reason, time(health->checkedAt), health->detail)
                         : call ? tr("No diagnostic has run. The configured endpoint has not been verified.")
                                : call.error().message);
        controls_->clear();
        shownReport_.clear();
        return;
    }
    const auto &identity = report->identity;
    identity_->setText(
        tr("Manufacturer: %1\nModel: %2 · Firmware: %3\nDevice OS: %4 · Protocol: %5\nAuthentication: %6 · "
           "Permission: %7")
            .arg(known(identity.manufacturer), known(identity.model), known(identity.firmware),
                 known(identity.operatingSystem), known(identity.protocol),
                 report->authenticated ? tr("Reported authenticated session") : tr("Unverified"),
                 report->administrator ? tr("Router administrator reported")
                                       : tr("No administrator session verified")));
    health_->setText((health ? health->state.reason + " · " + time(health->checkedAt) + "\n" : QString()) +
                     report->transportDetail + tr("\nFresh evidence; automatic expiry is enabled."));
    for (const auto &capability : report->capabilities) {
        QStringList requirements;
        if (capability.requiresAuthentication)
            requirements << tr("Authentication");
        if (capability.requiresAdministrator)
            requirements << tr("Router administrator");
        for (const auto &metadata : report->metadata)
            if (metadata.kind == capability.kind) {
                if (!metadata.operatingSystem.isEmpty())
                    requirements << metadata.operatingSystem;
                if (!metadata.minimumVersion.isNull())
                    requirements << "Version >= " + metadata.minimumVersion.toString();
                if (!metadata.maximumVersion.isNull())
                    requirements << "Version <= " + metadata.maximumVersion.toString();
                if (metadata.requiresAuthentication)
                    requirements << tr("Authentication");
                if (metadata.requiresAdministrator)
                    requirements << tr("Router administrator");
                for (auto dependency : metadata.dependencies)
                    requirements << routerCapabilityName(dependency);
                requirements << metadata.protocols;
                if (!metadata.limitation.isEmpty())
                    requirements << metadata.limitation;
            }
        requirements << capability.state.reason;
        if (!capability.limitation.isEmpty())
            requirements << capability.limitation;
        row(capabilities_,
            {routerCapabilityName(capability.kind), capability.canRead ? tr("Yes") : tr("No"),
             capability.canWrite ? tr("Yes") : tr("No"), availabilityLabel(capability.state.availability),
             verificationLabel(capability.state.verification), requirements.join(" · "),
             capability.evidence ? capability.evidence->source : tr("Unreported"),
             capability.evidence ? time(capability.evidence->observedAt) : tr("Unreported")});
    }
    auto tag = id.toString() + "/" + report->checkedAt.toString(Qt::ISODateWithMs) + "/" + report->revision;
    if (tag != shownReport_) {
        controls_->setReport(*report, adapterId, call ? std::optional(call.value()) : std::nullopt);
        shownReport_ = tag;
    }
}
} // namespace netraxis

namespace netraxis {
void RouterPage::login() {
    if (selectedId().isNull())
        return;
    const auto id = selectedId();
    auto call = coordinator_.callFor(id);
    if (!call) {
        message_->setText(call.error().message);
        return;
    }
    auto handle = coordinator_.registry().find(call.value().profile.adapterId);
    if (!handle) {
        message_->setText(handle.error().message);
        return;
    }
    if (auto contract = std::dynamic_pointer_cast<IRouterAuthenticationContract>(handle.value().adapter)) {
        auto support = contract->authenticationSupport(call.value());
        if (!support) {
            message_->setText(support.error().message);
            return;
        }
    }
    QDialog dialog(this);
    dialog.setWindowTitle(tr("Log in to selected router"));
    QFormLayout form(&dialog);
    QLineEdit password;
    password.setEchoMode(QLineEdit::Password);
    password.setMaxLength(4096);
    QCheckBox saved(tr("Use previously saved password")),
        remember(tr("Save this password in the OS secure vault"));
    auto profiles = coordinator_.profiles();
    if (profiles)
        for (const auto &profile : profiles.value())
            if (profile.id == id) {
                saved.setEnabled(profile.endpoint.scheme() == "https" && !profile.credentialRef.isEmpty());
                remember.setEnabled(profile.endpoint.scheme() == "https" && profile.credentialRef.isEmpty());
            }
    form.addRow(tr("Password"), &password);
    form.addRow(&saved);
    form.addRow(&remember);
    connect(&saved, &QCheckBox::toggled, &password, &QWidget::setDisabled);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    form.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted) {
        password.clear();
        return;
    }
    std::shared_ptr<SecretValue> secret;
    if (!saved.isChecked()) {
        auto bytes = password.text().toUtf8();
        secret = std::make_shared<SecretValue>(std::span<const unsigned char>(
            reinterpret_cast<const unsigned char *>(bytes.constData()), size_t(bytes.size())));
        bytes.fill(0);
    }
    password.clear();
    authentication_.login(id, std::move(secret), remember.isChecked() && !saved.isChecked());
}
} // namespace netraxis
