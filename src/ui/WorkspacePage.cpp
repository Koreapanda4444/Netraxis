#include "WorkspacePage.h"
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTabWidget>
#include <QVBoxLayout>
namespace netraxis {
namespace {
QMessageBox::StandardButton confirm(QWidget *parent, const QString &title, const QString &message) {
    QMessageBox box(QMessageBox::Question, title, {}, QMessageBox::Yes | QMessageBox::No, parent);
    box.setTextFormat(Qt::PlainText);
    box.setText(message);
    box.setDefaultButton(QMessageBox::No);
    return static_cast<QMessageBox::StandardButton>(box.exec());
}
QTableWidget *grid(const QString &name, const QStringList &columns, QWidget *parent) {
    auto *table = new QTableWidget(0, columns.size(), parent);
    table->setObjectName(name);
    table->setHorizontalHeaderLabels(columns);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setStretchLastSection(true);
    table->setMinimumHeight(120);
    return table;
}
void row(QTableWidget *table, const QStringList &values) {
    int index = table->rowCount();
    table->insertRow(index);
    for (int i = 0; i < values.size(); ++i) {
        auto *item = new QTableWidgetItem(values[i]);
        item->setToolTip(values[i]);
        table->setItem(index, i, item);
    }
}
void sizeGrid(QTableWidget *table) {
    table->resizeColumnsToContents();
    for (int i = 0; i < table->columnCount(); ++i)
        table->setColumnWidth(i, qMin(500, table->columnWidth(i)));
    table->resizeRowsToContents();
}
QString describe(const NetworkFingerprint &network) {
    QStringList values;
    for (const auto &factor : network.factors) {
        auto value = factor.kind == NetworkSignalKind::Ssid
                         ? QString::fromUtf8(QByteArray::fromHex(factor.value.toLatin1()))
                         : factor.value;
        values << networkSignalName(factor.kind) + ": " + value;
    }
    return values.join("; ");
}
} // namespace
WorkspacePage::WorkspacePage(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->addWidget(new QLabel(tr("<h2>Workspaces</h2>"), this));
    current_ = new QLabel(tr("No network observations are available."), this);
    current_->setObjectName("workspaceCurrent");
    current_->setTextFormat(Qt::PlainText);
    current_->setWordWrap(true);
    layout->addWidget(current_);
    auto *actions = new QHBoxLayout;
    auto button = [&](const QString &text, const QString &name, QHBoxLayout *bar) {
        auto *result = new QPushButton(text, this);
        result->setObjectName(name);
        bar->addWidget(result);
        return result;
    };
    auto *add = button(tr("Add workspace"), "workspaceAdd", actions);
    auto *editButton = button(tr("Edit workspace"), "workspaceEdit", actions);
    auto *remove = button(tr("Delete workspace"), "workspaceDelete", actions);
    auto *refresh = button(tr("Refresh network"), "workspaceRefresh", actions);
    actions->addStretch();
    layout->addLayout(actions);
    table_ = grid("workspaceRecords",
                  {tr("Workspace"), tr("Enabled"), tr("Recognition policy"), tr("Created")}, this);
    layout->addWidget(table_);
    auto *selection = new QHBoxLayout;
    select_ = button(tr("Use selected workspace"), "workspaceSelect", selection);
    remember_ = button(tr("Remember current network"), "workspaceRemember", selection);
    selection->addStretch();
    layout->addLayout(selection);
    auto *tabs = new QTabWidget(this);
    tabs->setObjectName("workspaceDetails");
    layout->addWidget(tabs);
    auto tab = [&](const QString &label, const QString &name, const QStringList &columns, QHBoxLayout **bar) {
        auto *page = new QWidget(tabs);
        auto *box = new QVBoxLayout(page);
        if (bar) {
            *bar = new QHBoxLayout;
            box->addLayout(*bar);
        }
        auto *table = grid(name, columns, page);
        box->addWidget(table);
        tabs->addTab(page, label);
        return table;
    };
    currentNetworks_ =
        tab(tr("Current network"), "workspaceCurrentNetworks",
            {tr("Interface ID"), tr("Observed identity"), tr("Sources"), tr("Captured")}, nullptr);
    candidates_ = tab(tr("Recognition reasons"), "workspaceCandidates",
                      {tr("Candidate"), tr("Match score / 100"), tr("Reasons")}, nullptr);
    QHBoxLayout *networkBar = nullptr;
    networks_ = tab(tr("Remembered networks"), "workspaceNetworks",
                    {tr("Interface"), tr("Remembered observations"), tr("Captured")}, &networkBar);
    auto *forget = button(tr("Forget selected network"), "workspaceForget", networkBar);
    networkBar->addStretch();
    QHBoxLayout *linkBar = nullptr;
    links_ = tab(tr("Routers and devices"), "workspaceLinks", {tr("Type"), tr("Profile"), tr("Details")},
                 &linkBar);
    auto *newRouter = button(tr("Register router"), "workspaceNewRouter", linkBar);
    auto *newDevice = button(tr("Register device"), "workspaceNewDevice", linkBar);
    auto *linkRouter = button(tr("Link router"), "workspaceLinkRouter", linkBar);
    auto *linkDevice = button(tr("Link device"), "workspaceLinkDevice", linkBar);
    auto *unlink = button(tr("Unlink selected"), "workspaceUnlink", linkBar);
    linkBar->addStretch();
    history_ = tab(tr("Connection history"), "workspaceHistory",
                   {tr("Time"), tr("Event"), tr("Network"), tr("Reason")}, nullptr);
    detailState_ = new QLabel(this);
    detailState_->setObjectName("workspaceDetailState");
    detailState_->setTextFormat(Qt::PlainText);
    detailState_->setWordWrap(true);
    layout->addWidget(detailState_);
    setEnabled(false);
    connect(add, &QPushButton::clicked, this, [this] { edit(true); });
    connect(editButton, &QPushButton::clicked, this, [this] { edit(false); });
    connect(refresh, &QPushButton::clicked, this, &WorkspacePage::refreshRequested);
    connect(table_, &QTableWidget::itemSelectionChanged, this, &WorkspacePage::details);
    connect(remove, &QPushButton::clicked, this, [this] {
        const auto *record = selected();
        if (!record || !repository_)
            return;
        auto id = record->id;
        if (confirm(this, tr("Delete workspace"),
                    tr("Delete this workspace, its owned host/router/device profiles, "
                       "remembered networks, publication ownership and connection history? Remote rules remain configured. Close managed services before deleting their ownership records.")) != QMessageBox::Yes)
            return;
        WorkspaceRegistry registry(*repository_);
        report(registry.remove(id));
        reload();
    });
    connect(select_, &QPushButton::clicked, this, [this] {
        const auto *record = selected();
        if (!record || !session_)
            return;
        auto id = record->id;
        auto generation = session_->environment().generation;
        if (confirm(this, tr("Select workspace"),
                    tr("Use %1 for the currently observed connection? This selects a workspace "
                       "only; it does not apply network configuration.")
                        .arg(record->name)) != QMessageBox::Yes)
            return;
        report(session_->select(id, generation, true));
    });
    connect(remember_, &QPushButton::clicked, this, [this] {
        const auto *record = selected();
        if (!record || !session_)
            return;
        auto id = record->id;
        auto environment = session_->environment();
        QStringList preview;
        for (const auto &network : environment.networks)
            preview << describe(network);
        if (confirm(this, tr("Remember network"),
                    tr("Remember these observed connections for %1?\n\n%2\n\nRecognition is a "
                       "heuristic and does not approve configuration changes.")
                        .arg(record->name, preview.join('\n'))) != QMessageBox::Yes)
            return;
        report(session_->rememberCurrent(id, environment.generation, true));
        details();
    });
    connect(forget, &QPushButton::clicked, this, [this] {
        const auto *record = selected();
        int index = networks_->currentRow();
        if (!record || !repository_ || index < 0 || index >= remembered_.size())
            return;
        auto id = record->id;
        auto digest = remembered_[index].digest();
        if (confirm(this, tr("Forget network"), tr("Remove this network from workspace recognition?")) !=
            QMessageBox::Yes)
            return;
        report(repository_->forgetNetwork(id, digest));
        if (session_)
            session_->reload();
        details();
    });
    connect(newRouter, &QPushButton::clicked, this, [this] { registerProfile(true); });
    connect(newDevice, &QPushButton::clicked, this, [this] { registerProfile(false); });
    connect(linkRouter, &QPushButton::clicked, this, [this] { linkProfile(true); });
    connect(linkDevice, &QPushButton::clicked, this, [this] { linkProfile(false); });
    connect(unlink, &QPushButton::clicked, this, [this] {
        const auto *record = selected();
        int index = links_->currentRow();
        if (!record || !repository_ || index < 0)
            return;
        auto *item = links_->item(index, 0);
        auto id = QUuid(item->data(Qt::UserRole + 1).toString());
        report(item->data(Qt::UserRole).toBool() ? repository_->bindRouter(record->id, id, false)
                                                 : repository_->bindDevice(record->id, id, false));
        details();
    });
}
void WorkspacePage::report(const Status &status) {
    if (!status)
        QMessageBox::warning(this, tr("Workspace"), status.error().message);
}
const NetworkWorkspace *WorkspacePage::selected() const {
    int index = table_->currentRow();
    return index >= 0 && index < records_.size() ? &records_[index] : nullptr;
}
void WorkspacePage::setRepository(CoreRepository *repository) {
    repository_ = repository;
    setEnabled(repository_);
    reload();
}
void WorkspacePage::setSession(WorkspaceSession *session) {
    if (session_)
        disconnect(session_, nullptr, this, nullptr);
    session_ = session;
    if (session_)
        connect(session_, &WorkspaceSession::selectionChanged, this, &WorkspacePage::renderSession);
    renderSession();
}
void WorkspacePage::edit(bool create) {
    if (!repository_ || (!create && !selected()))
        return;
    NetworkWorkspace record = create ? NetworkWorkspace{} : *selected();
    QDialog dialog(this);
    dialog.setWindowTitle(create ? tr("Add workspace") : tr("Edit workspace"));
    dialog.setObjectName("workspaceEditor");
    auto *form = new QFormLayout(&dialog);
    auto *name = new QLineEdit(record.name, &dialog);
    name->setObjectName("workspaceName");
    name->setMaxLength(256);
    auto *description = new QPlainTextEdit(record.description, &dialog);
    description->setObjectName("workspaceDescription");
    description->setMaximumHeight(100);
    auto *enabled = new QCheckBox(tr("Enabled"), &dialog);
    enabled->setObjectName("workspaceEnabled");
    enabled->setChecked(create || record.enabled);
    auto *policy = new QComboBox(&dialog);
    policy->setObjectName("workspacePolicy");
    policy->addItems({tr("Manual selection only"), tr("Recognize when evidence is sufficient")});
    policy->setCurrentIndex(create ? 1 : int(record.policy));
    form->addRow(tr("Name"), name);
    form->addRow(tr("Description"), description);
    form->addRow(enabled);
    form->addRow(tr("Policy"), policy);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    WorkspaceRegistry registry(*repository_);
    if (create) {
        auto saved =
            registry.create(name->text(), description->toPlainText(),
                            static_cast<WorkspacePolicy>(policy->currentIndex()), enabled->isChecked());
        if (!saved)
            report(Status::failure(saved.error()));
    } else {
        record.name = name->text();
        record.description = description->toPlainText();
        record.enabled = enabled->isChecked();
        record.policy = static_cast<WorkspacePolicy>(policy->currentIndex());
        report(registry.update(record));
    }
    reload();
}
void WorkspacePage::reload() {
    QUuid previous;
    if (selected())
        previous = selected()->id;
    QSignalBlocker blocker(table_);
    table_->setRowCount(0);
    records_.clear();
    if (repository_) {
        auto values = repository_->workspaces();
        if (!values) {
            report(Status::failure(values.error()));
            return;
        }
        records_ = values.value();
        int select = 0;
        for (int i = 0; i < records_.size(); ++i) {
            const auto &record = records_[i];
            row(table_, {record.name, record.enabled ? tr("Yes") : tr("No"),
                         record.policy == WorkspacePolicy::ManualOnly ? tr("Manual") : tr("When confident"),
                         record.createdAt.toLocalTime().toString(Qt::ISODate)});
            if (record.id == previous)
                select = i;
        }
        if (!records_.isEmpty())
            table_->selectRow(select);
    }
    sizeGrid(table_);
    if (session_)
        session_->reload();
    details();
    renderSession();
}
void WorkspacePage::renderSession() {
    candidates_->setRowCount(0);
    currentNetworks_->setRowCount(0);
    bool ready = session_ && session_->environment().fresh();
    select_->setEnabled(ready && selected() && selected()->enabled);
    remember_->setEnabled(ready && selected() && selected()->enabled);
    if (!session_) {
        current_->setText(tr("No network recognition session is available."));
        return;
    }
    for (const auto &network : session_->environment().networks) {
        QStringList sources;
        for (const auto &factor : network.factors)
            if (!sources.contains(factor.source))
                sources.push_back(factor.source);
        row(currentNetworks_, {network.nativeInterfaceId, describe(network), sources.join(", "),
                               network.observedAt.toLocalTime().toString(Qt::ISODate)});
    }
    sizeGrid(currentNetworks_);
    const auto &selection = session_->selection();
    QString label;
    switch (selection.kind) {
    case WorkspaceMatchKind::Recognized:
        label = tr("Recognized workspace");
        break;
    case WorkspaceMatchKind::Manual:
        label = tr("Selected workspace");
        break;
    case WorkspaceMatchKind::Ambiguous:
        label = tr("Multiple possible workspaces — choose explicitly");
        break;
    case WorkspaceMatchKind::Unknown:
        label = tr("Unknown network");
        break;
    case WorkspaceMatchKind::Unavailable:
        label = tr("Network recognition unavailable");
        break;
    }
    for (const auto &candidate : selection.candidates) {
        if (candidate.workspaceId == selection.workspaceId)
            label += ": " + candidate.name;
        row(candidates_,
            {candidate.name, QString::number(candidate.match.score), candidate.match.reasons.join('\n')});
    }
    current_->setText(
        label + "\n" + selection.reason +
        (session_->persistenceError().isEmpty() ? QString() : "\n" + session_->persistenceError()));
    sizeGrid(candidates_);
    details();
}
void WorkspacePage::details() {
    QByteArray previousNetwork;
    int networkRow = networks_->currentRow();
    if (networkRow >= 0 && networkRow < remembered_.size())
        previousNetwork = remembered_[networkRow].digest();
    QString previousLink;
    if (links_->currentRow() >= 0)
        previousLink = links_->item(links_->currentRow(), 0)->data(Qt::UserRole + 1).toString();
    networks_->setRowCount(0);
    links_->setRowCount(0);
    history_->setRowCount(0);
    remembered_.clear();
    const auto *record = selected();
    const bool usable = session_ && session_->environment().fresh() && record && record->enabled;
    select_->setEnabled(usable);
    remember_->setEnabled(usable);
    if (!record || !repository_) {
        detailState_->setText(tr("Select a saved workspace."));
        return;
    }
    detailState_->setText(record->description);
    auto remembered = repository_->rememberedNetworks(record->id);
    if (!remembered) {
        detailState_->setText(remembered.error().message);
        return;
    }
    remembered_ = remembered.value();
    for (const auto &network : remembered_)
        row(networks_, {network.nativeInterfaceId, describe(network),
                        network.observedAt.toLocalTime().toString(Qt::ISODate)});
    auto routers = repository_->registeredRouters();
    auto devices = repository_->registeredDevices();
    auto routerIds = repository_->linkedRouters(record->id);
    auto deviceIds = repository_->linkedDevices(record->id);
    if (!routers || !devices || !routerIds || !deviceIds) {
        detailState_->setText(tr("Registered profile relationships could not be read."));
        return;
    }
    for (const auto &router : routers.value())
        if (routerIds.value().contains(router.id)) {
            row(links_, {tr("Router"), router.name, router.endpoint.toDisplayString()});
            auto *item = links_->item(links_->rowCount() - 1, 0);
            item->setData(Qt::UserRole, true);
            item->setData(Qt::UserRole + 1, router.id.toString());
        }
    for (const auto &device : devices.value())
        if (deviceIds.value().contains(device.id)) {
            row(links_, {tr("Device"), device.name, QString::fromLatin1(device.hardwareAddress.toHex(':'))});
            auto *item = links_->item(links_->rowCount() - 1, 0);
            item->setData(Qt::UserRole, false);
            item->setData(Qt::UserRole + 1, device.id.toString());
        }
    auto history = repository_->workspaceHistory(record->id);
    if (!history) {
        detailState_->setText(history.error().message);
        return;
    }
    for (const auto &event : history.value())
        row(history_, {event.observedAt.toLocalTime().toString(Qt::ISODate), workspaceEventName(event.event),
                       QString::fromLatin1(event.environmentSignature.left(12)), event.reasons.join('\n')});
    for (int i = 0; i < remembered_.size(); ++i)
        if (remembered_[i].digest() == previousNetwork)
            networks_->selectRow(i);
    for (int i = 0; i < links_->rowCount(); ++i)
        if (links_->item(i, 0)->data(Qt::UserRole + 1).toString() == previousLink)
            links_->selectRow(i);
    sizeGrid(networks_);
    sizeGrid(links_);
    sizeGrid(history_);
}
void WorkspacePage::registerProfile(bool router) {
    const auto *workspace = selected();
    if (!workspace || !repository_)
        return;
    auto workspaceId = workspace->id;
    QDialog dialog(this);
    dialog.setWindowTitle(router ? tr("Register router") : tr("Register device"));
    auto *form = new QFormLayout(&dialog);
    auto *name = new QLineEdit(&dialog);
    auto *detail = new QLineEdit(&dialog);
    name->setMaxLength(256);
    detail->setPlaceholderText(router ? "https://192.168.1.1" : "AA:BB:CC:DD:EE:FF");
    form->addRow(tr("Profile name"), name);
    form->addRow(router ? tr("Management URL") : tr("MAC address"), detail);
    auto *plaintext = new QCheckBox(tr("Allow unencrypted HTTP management"), &dialog);
    if (router)
        form->addRow(plaintext);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    if (router)
        report(repository_->save(RouterProfile{QUuid::createUuid(),
                                               workspaceId,
                                               name->text().trimmed(),
                                               "manual",
                                               {},
                                               QUrl(detail->text().trimmed()),
                                               plaintext->isChecked()}));
    else {
        auto text = detail->text().trimmed();
        text.remove(':').remove('-');
        auto mac = QByteArray::fromHex(text.toLatin1());
        if (mac.size() != 6 || QString::fromLatin1(mac.toHex()).compare(text, Qt::CaseInsensitive)) {
            report(Status::failure(
                {ErrorCode::InvalidInput, tr("Enter a six-byte MAC address."), false, "workspace"}));
            return;
        }
        report(
            repository_->save(LanDevice{QUuid::createUuid(), workspaceId, name->text().trimmed(), mac, {}}));
    }
    details();
}
void WorkspacePage::linkProfile(bool router) {
    const auto *workspace = selected();
    if (!workspace || !repository_)
        return;
    auto workspaceId = workspace->id;
    QStringList names;
    QVector<QUuid> ids;
    if (router) {
        auto profiles = repository_->registeredRouters();
        if (!profiles) {
            report(Status::failure(profiles.error()));
            return;
        }
        for (const auto &profile : profiles.value()) {
            names << profile.name + " [" + profile.id.toString(QUuid::WithoutBraces).left(8) + "]";
            ids << profile.id;
        }
    } else {
        auto profiles = repository_->registeredDevices();
        if (!profiles) {
            report(Status::failure(profiles.error()));
            return;
        }
        for (const auto &profile : profiles.value()) {
            names << profile.name + " [" + profile.id.toString(QUuid::WithoutBraces).left(8) + "]";
            ids << profile.id;
        }
    }
    if (ids.isEmpty()) {
        QMessageBox::information(this, tr("Link profile"),
                                 tr("No profiles are registered. Register a profile first."));
        return;
    }
    bool ok = false;
    auto choice =
        QInputDialog::getItem(this, tr("Link profile"), tr("Registered profile"), names, 0, false, &ok);
    if (!ok)
        return;
    int index = names.indexOf(choice);
    if (index >= 0)
        report(router ? repository_->bindRouter(workspaceId, ids[index])
                      : repository_->bindDevice(workspaceId, ids[index]));
    details();
}
} // namespace netraxis
