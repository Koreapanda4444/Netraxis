#include "PlatformStatusPage.h"
#include "StatusSurface.h"
#include "platform/base/PlatformFactory.h"
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QTabWidget>
#include <QJsonDocument>
#include <QVBoxLayout>
namespace netraxis {
namespace {
QLabel *plain(QWidget *parent) {
    auto *label = new QLabel(parent);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}
QTableWidget *table(const QStringList &columns, const QString &name, QWidget *parent) {
    auto *result = new QTableWidget(0, int(columns.size()), parent);
    result->setObjectName(name);
    result->setHorizontalHeaderLabels(columns);
    result->setEditTriggers(QAbstractItemView::NoEditTriggers);
    result->setSelectionBehavior(QAbstractItemView::SelectRows);
    result->verticalHeader()->hide();
    result->horizontalHeader()->setStretchLastSection(true);
    result->setMinimumHeight(180);
    return result;
}
void cell(QTableWidget *table, int row, int column, const QString &text) {
    auto *item = new QTableWidgetItem(text);
    item->setToolTip(text);
    table->setItem(row, column, item);
}
} // namespace
PlatformStatusPage::PlatformStatusPage(TaskManager &tasks, int timeoutMs, QWidget *parent,
                                       std::shared_ptr<INetworkPlatform> platform)
    : QWidget(parent), platform_(std::move(platform)), timeoutMs_(qBound(500, timeoutMs, 120000)) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(new QLabel(tr("<h3>Local network platform</h3>"), this));
    provider_ = plain(this);
    provider_->setObjectName("platformProvider");
    permissions_ = plain(this);
    permissions_->setObjectName("platformPermissions");
    freshness_ = plain(this);
    freshness_->setObjectName("platformFreshness");
    layout->addWidget(provider_);
    layout->addWidget(permissions_);
    layout->addWidget(freshness_);
    status_ = new StatusSurface(
        {Availability::Unknown, Verification::Unverified,
         tr("Native collection has not run. Internet and service reachability are unverified.")},
        this);
    layout->addWidget(status_);
    auto *actions = new QHBoxLayout;
    refresh_ = new QPushButton(tr("Refresh platform"), this);
    cancel_ = new QPushButton(tr("Cancel refresh"), this);
    cancel_->setEnabled(false);
    actions->addWidget(refresh_);
    actions->addWidget(cancel_);
    actions->addStretch();
    layout->addLayout(actions);
    auto *tabs = new QTabWidget(this);
    tabs->setObjectName("platformDetails");
    layout->addWidget(tabs);
    auto detail = [&](const QString &key, const QString &title, const QStringList &columns) {
        auto *page = new QWidget(tabs);
        auto *box = new QVBoxLayout(page);
        auto *state = plain(page);
        state->setText(tr("Collection has not run."));
        box->addWidget(state);
        auto *grid = table(columns, "platform" + key, page);
        box->addWidget(grid);
        tabs->addTab(page, title);
        detailTables_.insert(key, grid);
        detailStates_.insert(key, state);
        return grid;
    };
    interfaces_ = detail("Interfaces", tr("Interfaces"),
                         {tr("Interface"), tr("Native ID"), tr("Link state"), tr("Addresses"), tr("Source"),
                          tr("MAC"), tr("MTU")});
    detail("Routes", tr("Routes"),
           {tr("Destination"), tr("Gateway"), tr("Interface"), tr("Metric"), tr("Table"), tr("Source")});
    detail("DNS", tr("DNS"),
           {tr("Interface / scope"), tr("Configured servers"), tr("Observed system servers"),
            tr("Search domains"), tr("Source")});
    detail("Neighbors", tr("Neighbors"),
           {tr("Interface"), tr("Address"), tr("MAC"), tr("State"), tr("Source")});
    detail("WiFi", tr("Wi-Fi"),
           {tr("Interface"), tr("Association"), tr("SSID"), tr("BSSID"), tr("Signal dBm"), tr("Channel"),
            tr("Transmit bit/s"), tr("Limitation")});
    detail("Sockets", tr("Sockets"),
           {tr("Protocol"), tr("Local address"), tr("Port"), tr("Remote address"), tr("Port"), tr("State"),
            tr("PID"), tr("Executable"), tr("Source")});
    detail("Traffic", tr("Traffic"),
           {tr("Interface"), tr("Received bytes"), tr("Transmitted bytes"), tr("Receive B/s"),
            tr("Transmit B/s"), tr("Counter reset"), tr("Source")});
    detail("DHCP", tr("DHCP"),
           {tr("Interface"), tr("Address"), tr("Server"), tr("Acquired"), tr("Expires"), tr("Source")});
    detail("Firewall", tr("Firewall"),
           {tr("Name"), tr("Direction"), tr("Action"), tr("Protocol"), tr("Local ports"), tr("Application"),
            tr("Owner"), tr("Native details")});
    detail("Proxy", tr("Proxy"), {tr("Source"), tr("System settings")});
    detail("Ownership", tr("Network services"),
           {tr("Interface"), tr("Manager / service"), tr("Managed"), tr("Persistent configuration")});
    detail("Policy", tr("Routing policy"),
           {tr("Family"), tr("Priority"), tr("Table"), tr("Source prefix"), tr("Destination prefix"),
            tr("Action"), tr("Selectors")});
    capabilities_ = detail("Capabilities", tr("Capabilities"),
                           {tr("Feature"), tr("Support / permission"), tr("Collection"), tr("Reason")});
    auto created =
        platform_ ? Result<std::shared_ptr<INetworkPlatform>>::success(platform_) : createNetworkPlatform();
    if (!created) {
        provider_->setText(tr("No local platform provider is available."));
        status_->setError(created.error());
        refresh_->setEnabled(false);
        freshness();
        return;
    }
    platform_ = created.value();
    coordinator_ = new PlatformCoordinator(tasks, platform_, this);
    events_.start();
    capabilities(inspectCapabilities(*platform_));
    debounce_.setSingleShot(true);
    debounce_.setInterval(250);
    connect(&debounce_, &QTimer::timeout, this, [this] { refresh(); });
    connect(&events_, &SystemNetworkEvents::changed, this, [this](const SystemNetworkEvent &event) {
        if (!event.refreshRequired)
            return;
        emit observationsInvalidated(
            tr("The system reported a network change. Recognition is suspended until collection completes."));
        if (refreshing_)
            refreshPending_ = true;
        else
            debounce_.start();
    });
    connect(refresh_, &QPushButton::clicked, this, [this] { refresh(); });
    connect(cancel_, &QPushButton::clicked, coordinator_, &PlatformCoordinator::cancelRefresh);
    connect(status_, &StatusSurface::retryRequested, this, [this] { refresh(); });
    connect(coordinator_, &PlatformCoordinator::refreshingChanged, this, [this](bool active) {
        refreshing_ = active;
        refresh_->setEnabled(!active);
        cancel_->setEnabled(active);
        if (!active && refreshPending_) {
            refreshPending_ = false;
            debounce_.start();
        }
    });
    connect(coordinator_, &PlatformCoordinator::snapshotReady, this, &PlatformStatusPage::display);
    connect(coordinator_, &PlatformCoordinator::failed, this, [this](const Error &error) {
        refreshFailed_ = true;
        emit observationsInvalidated(error.message);
        status_->setError(error);
        for (int row = 0; row < capabilities_->rowCount(); ++row) {
            auto *state = capabilities_->item(row, 2);
            if (state && (state->text() == verificationLabel(Verification::Healthy) ||
                          state->text() == verificationLabel(Verification::Degraded)))
                state->setText(tr("Unverified after refresh failure"));
        }
        freshness();
    });
    freshnessTimer_.setInterval(1000);
    connect(&freshnessTimer_, &QTimer::timeout, this, [this] {
        freshness();
        if (!refreshing_ &&
            (!snapshot_ || snapshot_->completedAt.msecsTo(QDateTime::currentDateTimeUtc()) >= 5000))
            refresh();
    });
    freshnessTimer_.start();
    freshness();
    QTimer::singleShot(0, this, [this] { refresh(); });
}
PlatformStatusPage::~PlatformStatusPage() {
    debounce_.stop();
    freshnessTimer_.stop();
    events_.disconnect(this);
    events_.stop();
    if (coordinator_)
        coordinator_->stop();
}
void PlatformStatusPage::setTimeout(int value) { timeoutMs_ = qBound(500, value, 120000); }
void PlatformStatusPage::refresh() {
    if (!coordinator_ || refreshing_)
        return;
    debounce_.stop();
    auto started = coordinator_->refresh(timeoutMs_);
    if (!started) {
        refreshFailed_ = true;
        status_->setError(started.error());
        freshness();
        return;
    }
    status_->setState({Availability::ReadOnly, Verification::Unverified,
                       tr("Collecting local state. Previous observations remain historical until this "
                          "refresh completes.")});
}
void PlatformStatusPage::capabilities(CapabilityReport report) {
    provider_->setText(
        tr("Platform: %1 — Provider: %2").arg(report.platform.name, report.platform.implementation));
    const auto level = report.permissions.level;
    permissions_->setText(
        tr("Process permission: %1. Configuration changes require separate explicit approval.")
            .arg(level == PrivilegeLevel::Elevated   ? tr("administrator")
                 : level == PrivilegeLevel::Standard ? tr("standard user")
                                                     : tr("unknown")));
    if (report.permissions.error)
        permissions_->setText(permissions_->text() + "\n" + report.permissions.error->message);
    capabilities_->setRowCount(int(report.features.size()));
    int row = 0;
    for (auto feature : report.features) {
        if (feature.feature == PlatformFeature::Events)
            feature.state = events_.state();
        cell(capabilities_, row, 0, platformFeatureName(feature.feature));
        cell(capabilities_, row, 1, availabilityLabel(feature.state.availability));
        cell(capabilities_, row, 2, verificationLabel(feature.state.verification));
        cell(capabilities_, row, 3, feature.state.reason);
        ++row;
    }
    capabilities_->resizeColumnsToContents();
    capabilities_->setColumnWidth(3, 400);
    capabilities_->resizeRowsToContents();
}
void PlatformStatusPage::display(const PlatformSnapshot &snapshot) {
    snapshot_ = snapshot;
    refreshFailed_ = false;
    emit snapshotAvailable(snapshot);
    auto report = snapshot.capabilities;
    for (auto &feature : report.features) {
        if (feature.feature == PlatformFeature::Interfaces ||
            (feature.feature == PlatformFeature::Addresses && feature.canRead))
            feature.state = snapshot.interfaces.state;
        else if (feature.feature == PlatformFeature::Routes)
            feature.state = snapshot.routes.state;
        else if (feature.feature == PlatformFeature::Resolvers)
            feature.state = snapshot.resolvers.state;
        else if (feature.feature == PlatformFeature::Dhcp)
            feature.state = snapshot.leases.state;
        else if (feature.feature == PlatformFeature::Neighbors)
            feature.state = snapshot.neighbors.state;
        else if (feature.feature == PlatformFeature::WiFi)
            feature.state = snapshot.wifi.state;
        else if (feature.feature == PlatformFeature::Sockets || feature.feature == PlatformFeature::Processes)
            feature.state = snapshot.sockets.state;
        else if (feature.feature == PlatformFeature::Traffic)
            feature.state = snapshot.traffic.state;
        else if (feature.feature == PlatformFeature::Proxy)
            feature.state = snapshot.proxy.state;
        else if (feature.feature == PlatformFeature::Firewall)
            feature.state = snapshot.firewall.state;
    }
    capabilities(std::move(report));
    for (auto *grid : detailTables_)
        if (grid != capabilities_)
            grid->setRowCount(0);
    QHash<QUuid, QString> names;
    QHash<QString, QString> nativeNames;
    if (snapshot.interfaces.observations)
        for (const auto &item : *snapshot.interfaces.observations) {
            names.insert(item.value.id, item.value.name);
            nativeNames.insert(item.value.nativeId, item.value.name);
        }
    auto append = [&](const QString &key, const QStringList &values) {
        auto *grid = detailTables_.value(key);
        if (grid->rowCount() >= 5000)
            return;
        int row = grid->rowCount();
        grid->insertRow(row);
        for (int i = 0; i < values.size(); ++i)
            cell(grid, row, i, values[i]);
    };
    auto state = [&](const QString &key, const auto &section) {
        auto text = availabilityLabel(section.state.availability) + " / " +
                    verificationLabel(section.state.verification) + " — " + section.state.reason;
        if (section.observations)
            text += tr(" Records: %1. Display limit: 5000.").arg(section.observations->size());
        detailStates_.value(key)->setText(text);
    };
    auto ip = [](const std::optional<IpAddress> &value) { return value ? value->text() : QString("—"); };
    auto number = [](const auto &value) { return value ? QString::number(*value) : QString("—"); };
    auto dns = [](const std::optional<QVector<IpAddress>> &values) {
        if (!values)
            return QString("Unreported");
        QStringList result;
        for (const auto &value : *values)
            result.push_back(value.text());
        return result.isEmpty() ? QString("None") : result.join(", ");
    };
    auto source = [](const auto &item) {
        return item.evidence.source + (item.evidence.errorCode ? QString(" (partial)") : QString());
    };
    auto json = [](const QJsonObject &value) {
        return QString::fromUtf8(QJsonDocument(value).toJson(QJsonDocument::Compact));
    };
    state("Interfaces", snapshot.interfaces);
    state("Routes", snapshot.routes);
    state("DNS", snapshot.resolvers);
    state("Neighbors", snapshot.neighbors);
    state("WiFi", snapshot.wifi);
    state("Sockets", snapshot.sockets);
    state("Traffic", snapshot.traffic);
    state("DHCP", snapshot.leases);
    state("Firewall", snapshot.firewall);
    state("Proxy", snapshot.proxy);
    state("Ownership", snapshot.ownership);
    state("Policy", snapshot.routingRules);
    if (snapshot.routes.observations)
        for (const auto &item : *snapshot.routes.observations) {
            const auto &v = item.value;
            append("Routes", {v.destination ? v.destination->text() : "—", ip(v.gateway),
                              names.value(v.interfaceId, v.interfaceId.toString(QUuid::WithoutBraces)),
                              number(v.metric), v.nativeTable, source(item)});
        }
    if (snapshot.resolvers.observations)
        for (const auto &item : *snapshot.resolvers.observations) {
            const auto &v = item.value;
            append("DNS",
                   {names.value(v.interfaceId, "Global / " + v.interfaceId.toString(QUuid::WithoutBraces)),
                    dns(v.servers.configured), dns(v.servers.observed), v.searchDomains.join(", "),
                    source(item)});
        }
    if (snapshot.neighbors.observations)
        for (const auto &item : *snapshot.neighbors.observations) {
            const auto &v = item.value;
            append("Neighbors", {nativeNames.value(v.nativeInterfaceId, v.nativeInterfaceId), ip(v.address),
                                 QString::fromLatin1(v.hardwareAddress.toHex(':')), v.state, source(item)});
        }
    if (snapshot.wifi.observations)
        for (const auto &item : *snapshot.wifi.observations) {
            const auto &v = item.value;
            append("WiFi", {nativeNames.value(v.nativeInterfaceId, v.nativeInterfaceId),
                            v.connected ? (*v.connected ? "Associated" : "Not associated") : "Unknown",
                            QString::fromUtf8(v.ssid), QString::fromLatin1(v.bssid.toHex(':')),
                            number(v.signalDbm), number(v.channel), number(v.transmitBitsPerSecond),
                            v.limitation + (item.evidence.errorCode ? " (partial observation)" : "")});
        }
    if (snapshot.sockets.observations)
        for (const auto &item : *snapshot.sockets.observations) {
            const auto &v = item.value;
            append("Sockets",
                   {v.transport == Transport::Tcp ? "TCP" : "UDP", ip(v.localAddress),
                    QString::number(v.localPort), ip(v.remoteAddress), QString::number(v.remotePort), v.state,
                    v.processId ? QString::number(v.processId) : "Unavailable",
                    v.processVisible ? v.executable : "Restricted / unavailable", source(item)});
        }
    if (snapshot.traffic.observations)
        for (const auto &item : *snapshot.traffic.observations) {
            const auto &v = item.value;
            append("Traffic", {nativeNames.value(v.nativeInterfaceId, v.nativeInterfaceId),
                               QString::number(v.receivedBytes), QString::number(v.transmittedBytes),
                               number(v.receiveBytesPerSecond), number(v.transmitBytesPerSecond),
                               v.resetDetected ? "Yes" : "No", source(item)});
        }
    if (snapshot.leases.observations)
        for (const auto &item : *snapshot.leases.observations) {
            const auto &v = item.value;
            append("DHCP",
                   {names.value(v.interfaceId, v.interfaceId.toString()), ip(v.address), ip(v.server),
                    v.acquiredAt.isValid() ? v.acquiredAt.toLocalTime().toString(Qt::ISODate) : "Unreported",
                    v.expiresAt.isValid() ? v.expiresAt.toLocalTime().toString(Qt::ISODate) : "Unreported",
                    source(item)});
        }
    if (snapshot.firewall.observations)
        for (const auto &item : *snapshot.firewall.observations) {
            detailStates_.value("Firewall")
                ->setText(detailStates_.value("Firewall")->text() +
                          " Profiles: " + json(item.value.profiles));
            for (const auto &v : item.value.rules)
                append("Firewall", {v.name, v.direction, v.action, v.protocol, v.localPorts, v.application,
                                    v.ownerTag, json(v.native)});
        }
    if (snapshot.proxy.observations)
        for (const auto &item : *snapshot.proxy.observations)
            append("Proxy", {item.value.source, json(item.value.settings)});
    if (snapshot.ownership.observations)
        for (const auto &item : *snapshot.ownership.observations) {
            const auto &v = item.value;
            append("Ownership", {nativeNames.value(v.nativeInterfaceId, v.nativeInterfaceId), v.manager,
                                 v.managed ? "Yes" : "No",
                                 v.canPersist ? "Manager supports persistence" : "Not available"});
        }
    if (snapshot.routingRules.observations)
        for (const auto &item : *snapshot.routingRules.observations) {
            const auto &v = item.value;
            append("Policy",
                   {QString::number(v.family), QString::number(v.priority), QString::number(v.table),
                    v.source, v.destination, v.action, json(v.selectors)});
        }

    if (snapshot.interfaces.observations) {
        for (const auto &observation : *snapshot.interfaces.observations) {
            const auto &value = observation.value;
            int row = interfaces_->rowCount();
            interfaces_->insertRow(row);
            QStringList addresses;
            for (const auto &address : value.addresses)
                addresses.push_back(address.address->text() + "/" + QString::number(address.prefix));
            cell(interfaces_, row, 0, value.name);
            cell(interfaces_, row, 1, value.nativeId);
            cell(interfaces_, row, 2,
                 value.operational ? (*value.operational ? tr("Running") : tr("Not running"))
                                   : tr("Unknown"));
            cell(interfaces_, row, 3,
                 addresses.isEmpty() ? tr("No addresses observed") : addresses.join('\n'));
            cell(interfaces_, row, 5, QString::fromLatin1(value.hardwareAddress.toHex(':')));
            cell(interfaces_, row, 6, number(value.mtu));
            cell(interfaces_, row, 4,
                 observation.evidence.source +
                     (observation.evidence.errorCode ? tr(" (partial fields)") : QString()));
        }
        status_->setState({Availability::ReadOnly, snapshot.interfaces.state.verification,
                           tr("Collected %1 interfaces. Link state and assigned addresses do not establish "
                              "internet or service reachability.")
                               .arg(interfaces_->rowCount())});
    } else if (snapshot.interfaces.error)
        status_->setError(*snapshot.interfaces.error);
    else
        status_->setState(snapshot.interfaces.state);
    for (auto *grid : detailTables_) {
        grid->resizeColumnsToContents();
        for (int column = 0; column < grid->columnCount(); ++column)
            grid->setColumnWidth(column, qMin(500, grid->columnWidth(column)));
        grid->resizeRowsToContents();
    }
    freshness();
}
void PlatformStatusPage::freshness() {
    if (!snapshot_) {
        freshness_->setText(tr("No collected snapshot. Internet and service reachability are unverified."));
        return;
    }
    if (!snapshot_->interfaces.observations) {
        freshness_->setText(tr("Last collection attempt: %1 — interface state is unavailable. Internet and "
                               "service reachability remain unverified.")
                                .arg(snapshot_->completedAt.toLocalTime().toString(Qt::ISODate)));
        return;
    }
    const auto now = QDateTime::currentDateTimeUtc();
    bool stale = now < snapshot_->completedAt || snapshot_->completedAt.msecsTo(now) >= 10000;
    for (const auto &value : *snapshot_->interfaces.observations)
        stale |= value.evidence.freshness(now) != Freshness::Fresh;
    freshness_->setText(tr("Last collection: %1 — %2. Internet and service reachability remain unverified.")
                            .arg(snapshot_->completedAt.toLocalTime().toString(Qt::ISODate),
                                 refreshFailed_ ? tr("refresh failed; previous snapshot")
                                 : stale        ? tr("stale; refresh required")
                                                : tr("recent collection")));
}
} // namespace netraxis
