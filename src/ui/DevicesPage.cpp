#include "DevicesPage.h"
#include "domain/AccessPointModels.h"
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QVBoxLayout>
namespace netraxis {
namespace {
QLabel *plain(const QString &text = {}) {
    auto *label = new QLabel(text);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}
QTableWidget *table(const QStringList &headers) {
    auto *widget = new QTableWidget(0, int(headers.size()));
    widget->setHorizontalHeaderLabels(headers);
    widget->setEditTriggers(QAbstractItemView::NoEditTriggers);
    widget->setSelectionBehavior(QAbstractItemView::SelectRows);
    widget->setSelectionMode(QAbstractItemView::SingleSelection);
    widget->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    widget->horizontalHeader()->setMaximumSectionSize(420);
    widget->verticalHeader()->hide();
    return widget;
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
    return date.isValid() ? date.toUTC().toString(Qt::ISODate) : "Unreported";
}
QString rate(std::optional<quint64> value) {
    return value ? QString::number(double(*value) / 1000000.0, 'f', 1) + " Mbit/s" : "Unreported";
}
QString mac(const QByteArray &value) {
    return value.isEmpty() ? "Unreported" : QString::fromLatin1(value.toHex(':'));
}
} // namespace
DevicesPage::DevicesPage(LanController &controller, QWidget *parent)
    : QWidget(parent), controller_(controller) {
    setObjectName("devicesPage");
    auto *layout = new QVBoxLayout(this);
    message_ = plain();
    layout->addWidget(message_);
    auto *scopeForm = new QFormLayout;
    scope_ = new QComboBox;
    scope_->setObjectName("lanScope");
    interval_ = new QSpinBox;
    interval_->setRange(15, 300);
    interval_->setValue(30);
    interval_->setSuffix(" s");
    limit_ = new QSpinBox;
    limit_->setRange(16, 1024);
    limit_->setValue(512);
    consent_ = new QCheckBox(tr("I administer this LAN and authorize passive observation of this subnet."));
    consent_->setObjectName("lanConsent");
    scopeForm->addRow(tr("Current interface / subnet"), scope_);
    auto *bounds = new QHBoxLayout;
    bounds->addWidget(interval_);
    bounds->addWidget(plain(tr("Maximum records")));
    bounds->addWidget(limit_);
    scopeForm->addRow(tr("Refresh interval"), bounds);
    layout->addLayout(scopeForm);
    layout->addWidget(consent_);
    auto *actions = new QHBoxLayout;
    auto *authorize = new QPushButton(tr("Observe subnet for 10 minutes"));
    authorize->setObjectName("authorizeLan");
    auto *stop = new QPushButton(tr("Stop observing"));
    auto *refresh = new QPushButton(tr("Refresh"));
    actions->addWidget(authorize);
    actions->addWidget(stop);
    actions->addWidget(refresh);
    layout->addLayout(actions);
    auto *tabs = new QTabWidget;
    layout->addWidget(tabs, 1);
    auto *devicePage = new QWidget;
    auto *deviceLayout = new QVBoxLayout(devicePage);
    auto *filters = new QHBoxLayout;
    search_ = new QLineEdit;
    search_->setPlaceholderText(tr("Search name, address or hardware identity"));
    search_->setObjectName("deviceSearch");
    favoritesOnly_ = new QCheckBox(tr("Favorites"));
    statusFilter_ = new QComboBox;
    statusFilter_->addItems({tr("All states"), tr("Observed now"), tr("No current observation")});
    filters->addWidget(search_, 1);
    filters->addWidget(favoritesOnly_);
    filters->addWidget(statusFilter_);
    deviceLayout->addLayout(filters);
    devices_ = table({tr("Name"), tr("State"), tr("Category"), tr("Favorite"), tr("Addresses"),
                      tr("Hardware"), tr("Last seen (UTC)")});
    devices_->setObjectName("deviceTable");
    devices_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
    devices_->setSortingEnabled(true);
    deviceLayout->addWidget(devices_, 1);
    auto *edit = new QFormLayout;
    alias_ = new QLineEdit;
    alias_->setMaxLength(160);
    alias_->setObjectName("deviceAlias");
    category_ = new QComboBox;
    for (int i = 0; i <= int(DeviceCategory::Other); ++i)
        category_->addItem(deviceCategoryName(DeviceCategory(i)), i);
    favorite_ = new QCheckBox(tr("Favorite"));
    auto *save = new QPushButton(tr("Save device preferences"));
    save->setObjectName("saveDevicePreferences");
    edit->addRow(tr("Alias"), alias_);
    auto *prefs = new QHBoxLayout;
    prefs->addWidget(category_);
    prefs->addWidget(favorite_);
    prefs->addWidget(save);
    edit->addRow(tr("Category"), prefs);
    deviceLayout->addLayout(edit);
    auto *probe = new QHBoxLayout;
    echoAddress_ = new QComboBox;
    echo_ = new QPushButton(tr("Check selected device once"));
    probe->addWidget(echoAddress_, 1);
    probe->addWidget(echo_);
    deviceLayout->addLayout(probe);
    details_ = new QPlainTextEdit;
    details_->setReadOnly(true);
    details_->setMaximumHeight(160);
    deviceLayout->addWidget(details_);
    tabs->addTab(devicePage, tr("Devices"));
    auto *wifiPage = new QWidget;
    auto *wifiLayout = new QVBoxLayout(wifiPage);
    wifiState_ = plain();
    wifiLayout->addWidget(wifiState_);
    wifi_ = table({tr("Interface"), tr("Association"), tr("SSID"), tr("BSSID / AP"), tr("Band / frequency"),
                   tr("Channel"), tr("Signal"), tr("RX link"), tr("TX link"), tr("AP / mesh role"),
                   tr("Source / time")});
    wifiLayout->addWidget(wifi_);
    wifiLayout->addWidget(plain(tr("Link rates describe the radio association, not Internet throughput. A "
                                   "shared SSID does not establish mesh membership. AP manufacturer and mesh "
                                   "membership remain unverified until explicitly reported by an adapter.")));
    tabs->addTab(wifiPage, tr("Wi-Fi / access points"));
    auto *dhcpPage = new QWidget;
    auto *dhcpLayout = new QVBoxLayout(dhcpPage);
    dhcpState_ = plain();
    dhcpLayout->addWidget(dhcpState_);
    dhcp_ = table({tr("Source"), tr("Interface"), tr("This computer's address"), tr("DHCP server"),
                   tr("Acquired"), tr("Expires"), tr("Evidence")});
    dhcpLayout->addWidget(dhcp_);
    dhcpLayout->addWidget(
        plain(tr("These are this computer's DHCP client settings. Router lease inventories and configured "
                 "reservations are separate data types. No router client table has been reported; no "
                 "reservations are inferred from these values.")));
    tabs->addTab(dhcpPage, tr("DHCP"));
    connect(&controller_, &LanController::changed, this, &DevicesPage::reload);
    connect(authorize, &QPushButton::clicked, this, [this] {
        if (scope_->currentIndex() < 0 || scope_->currentIndex() >= scopes_.size())
            return;
        auto scope = scopes_[scope_->currentIndex()];
        scope.intervalSeconds = interval_->value();
        scope.recordLimit = limit_->value();
        auto result = controller_.authorize(scope, consent_->isChecked());
        if (!result)
            message_->setText(result.error().message);
    });
    connect(stop, &QPushButton::clicked, &controller_, &LanController::revoke);
    connect(refresh, &QPushButton::clicked, &controller_, &LanController::refresh);
    connect(search_, &QLineEdit::textChanged, this, &DevicesPage::filter);
    connect(favoritesOnly_, &QCheckBox::toggled, this, &DevicesPage::filter);
    connect(statusFilter_, &QComboBox::currentIndexChanged, this, &DevicesPage::filter);
    connect(devices_, &QTableWidget::itemSelectionChanged, this, &DevicesPage::selected);
    connect(save, &QPushButton::clicked, this, [this] {
        auto *repo = controller_.repository();
        if (!repo || selectedId().isNull())
            return;
        auto result = repo->saveDevicePreferences({selectedId(), alias_->text(),
                                                   DeviceCategory(category_->currentData().toInt()),
                                                   favorite_->isChecked()});
        if (!result)
            message_->setText(result.error().message);
        else {
            preferencesDirty_ = false;
            reload();
        }
    });
    connect(alias_, &QLineEdit::textEdited, this, [this] { preferencesDirty_ = true; });
    connect(category_, &QComboBox::activated, this, [this] { preferencesDirty_ = true; });
    connect(favorite_, &QCheckBox::clicked, this, [this] { preferencesDirty_ = true; });
    connect(echo_, &QPushButton::clicked, this, [this] {
        auto address = IpAddress::parse(echoAddress_->currentData().toString());
        if (address)
            controller_.probe(selectedId(), address.value());
    });
    reload();
}
QUuid DevicesPage::selectedId() const {
    auto r = devices_->currentRow();
    return r >= 0 && devices_->item(r, 0) ? devices_->item(r, 0)->data(Qt::UserRole).toUuid() : QUuid{};
}
void DevicesPage::filter() {
    for (int r = 0; r < devices_->rowCount(); ++r) {
        QStringList values;
        for (int c = 0; c < devices_->columnCount(); ++c)
            values << devices_->item(r, c)->text();
        bool current = devices_->item(r, 1)->data(Qt::UserRole + 1).toBool();
        bool visible =
            values.join(' ').contains(search_->text(), Qt::CaseInsensitive) &&
            (!favoritesOnly_->isChecked() || devices_->item(r, 3)->text() == "Yes") &&
            (statusFilter_->currentIndex() == 0 || (statusFilter_->currentIndex() == 1 ? current : !current));
        devices_->setRowHidden(r, !visible);
    }
}
void DevicesPage::reload() {
    const auto selectedDevice = selectedId();
    const auto scopeKey = scope_->currentData().toString();
    QSignalBlocker block(devices_);
    devices_->setSortingEnabled(false);
    devices_->setRowCount(0);
    auto context = controller_.context();
    auto *repo = controller_.repository();
    if (context && repo) {
        auto profiles = repo->linkedDeviceProfiles(context.value().workspaceId);
        auto records = repo->lanDevices(context.value().workspaceId);
        if (profiles && records)
            for (const auto &profile : profiles.value()) {
                auto pref = repo->devicePreferences(profile.id);
                DevicePreferences preferences;
                if (pref)
                    preferences = pref.value();
                const LanDeviceRecord *record = nullptr;
                for (const auto &candidate : records.value())
                    if (candidate.profile.id == profile.id)
                        record = &candidate;
                const LanDeviceObservation *current = nullptr;
                if (controller_.collection())
                    for (const auto &candidate : controller_.collection()->devices)
                        if (candidate.deviceId == profile.id &&
                            candidate.observedAt.msecsTo(QDateTime::currentDateTimeUtc()) >= 0 &&
                            candidate.observedAt.msecsTo(QDateTime::currentDateTimeUtc()) < 30000)
                            current = &candidate;
                QStringList addresses;
                if (record)
                    for (const auto &fact : record->latest.addresses)
                        if (fact.address && !addresses.contains(fact.address->text()))
                            addresses << fact.address->text();
                if (!record)
                    for (const auto &address : profile.addresses)
                        addresses << address.text() + " (saved)";
                row(devices_,
                    {preferences.alias.isEmpty() ? profile.name : preferences.alias,
                     current ? devicePresenceName(currentDevicePresence(*current))
                             : tr("No current observation"),
                     deviceCategoryName(preferences.category), preferences.favorite ? "Yes" : "No",
                     addresses.join(", "), mac(profile.hardwareAddress),
                     record ? time(record->lastSeen) : tr("Never observed")},
                    profile.id);
                devices_->item(devices_->rowCount() - 1, 1)->setData(Qt::UserRole + 1, bool(current));
            }
        else
            message_->setText(!profiles ? profiles.error().message : records.error().message);
    }
    devices_->setSortingEnabled(true);
    for (int r = 0; r < devices_->rowCount(); ++r)
        if (devices_->item(r, 0)->data(Qt::UserRole).toUuid() == selectedDevice)
            devices_->selectRow(r);
    scope_->clear();
    scopes_.clear();
    auto available = controller_.scopes();
    if (available) {
        scopes_ = available.value();
        for (const auto &scope : scopes_)
            scope_->addItem(scope.interfaceName + " — " + scope.subnet->text(), scope.key());
    }
    auto oldScope = scope_->findData(scopeKey);
    if (oldScope >= 0)
        scope_->setCurrentIndex(oldScope);
    message_->setText(context ? controller_.message() : context.error().message);
    wifi_->setRowCount(0);
    dhcp_->setRowCount(0);
    if (controller_.snapshot()) {
        const auto &snapshot = *controller_.snapshot();
        auto overview = summarizeWiFi(snapshot);
        wifiState_->setText(availabilityLabel(overview.state.availability) + " · " +
                            verificationLabel(overview.state.verification) + " · " + overview.state.reason);
        for (const auto &link : overview.links) {
            const auto &a = link.association;
            row(wifi_,
                {link.interfaceName,
                 !a.connected   ? tr("Unverified")
                 : *a.connected ? tr("Associated")
                                : tr("Not associated"),
                 QString::fromUtf8(a.ssid), mac(a.bssid),
                 wifiBand(a.frequencyMHz) +
                     (a.frequencyMHz ? QString(" / %1 MHz").arg(*a.frequencyMHz) : QString()),
                 a.channel ? QString::number(*a.channel) : tr("Unreported"), wifiSignal(a.signalDbm),
                 rate(a.receiveBitsPerSecond), rate(a.transmitBitsPerSecond),
                 accessPointRoleName(AccessPointRole::Unknown),
                 link.evidence.source + " / " + time(link.evidence.observedAt) + " · " + link.state.reason});
        }
        dhcpState_->setText(availabilityLabel(snapshot.leases.state.availability) + " · " +
                            verificationLabel(snapshot.leases.state.verification) + " · " +
                            snapshot.leases.state.reason);
        if (snapshot.leases.observations)
            for (const auto &observation : *snapshot.leases.observations) {
                const auto &lease = observation.value;
                row(dhcp_,
                    {tr("Local DHCP client"), lease.interfaceId.toString(QUuid::WithoutBraces),
                     lease.address ? lease.address->text() : tr("Unreported"),
                     lease.server ? lease.server->text() : tr("Unreported"), time(lease.acquiredAt),
                     time(lease.expiresAt),
                     observation.evidence.source + " · " +
                         (observation.evidence.freshness() == Freshness::Fresh ? tr("Fresh") : tr("Stale"))});
            }
    } else {
        wifiState_->setText(tr("Refresh the platform observations for this connection."));
        dhcpState_->setText(wifiState_->text());
    }
    filter();
    selected();
}
void DevicesPage::selected() {
    auto id = selectedId();
    auto *repo = controller_.repository();
    auto context = controller_.context();
    echoAddress_->clear();
    echo_->setEnabled(false);
    if (!repo || !context || id.isNull()) {
        preferencesDevice_ = {};
        preferencesDirty_ = false;
        details_->clear();
        alias_->clear();
        favorite_->setChecked(false);
        return;
    }
    if (preferencesDevice_ != id) {
        preferencesDevice_ = id;
        preferencesDirty_ = false;
    }
    auto preferences = repo->devicePreferences(id);
    if (preferences && !preferencesDirty_) {
        alias_->setText(preferences.value().alias);
        category_->setCurrentIndex(int(preferences.value().category));
        favorite_->setChecked(preferences.value().favorite);
    }
    QStringList lines;
    auto history = repo->deviceHistory(context.value().workspaceId, id, 30);
    if (history)
        for (const auto &observation : history.value()) {
            QStringList addresses;
            for (const auto &fact : observation.addresses)
                if (fact.address)
                    addresses << fact.address->text() + " [" + fact.evidence.source + "; " +
                                     fact.nativeState + "]";
            lines << time(observation.observedAt) + " — " + devicePresenceName(observation.presence) + " — " +
                         addresses.join(", ");
            lines << observation.notes;
        }
    if (controller_.collection())
        for (const auto &observation : controller_.collection()->devices)
            if (observation.deviceId == id && !observation.identityConflict && !observation.localHost &&
                observation.observedAt.msecsTo(QDateTime::currentDateTimeUtc()) >= 0 &&
                observation.observedAt.msecsTo(QDateTime::currentDateTimeUtc()) < 30000)
                for (const auto &fact : observation.addresses)
                    if (fact.address && echoAddress_->findData(fact.address->text()) < 0)
                        echoAddress_->addItem(fact.address->text(), fact.address->text());
    echo_->setEnabled(controller_.authorized() && echoAddress_->count() > 0);
    if (controller_.lastEcho() && controller_.lastEcho()->deviceId == id) {
        const auto &sample = controller_.lastEcho()->sample;
        lines.prepend(
            time(sample.measuredAt) + " — " + sample.detail +
            (sample.roundTripMs ? QString(" (%1 ms)").arg(*sample.roundTripMs, 0, 'f', 2) : QString()));
    }
    lines.prepend(tr("Absence or an unanswered echo does not establish that a device is offline."));
    details_->setPlainText(lines.join('\n'));
}
} // namespace netraxis
