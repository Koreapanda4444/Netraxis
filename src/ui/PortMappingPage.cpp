#include "PortMappingPage.h"
#include "routers/UpnpMapping.h"
#include "routers/UdpMapping.h"
#include <QCheckBox>
#include <QComboBox>
#include <QCryptographicHash>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QSpinBox>
#include <QTableWidget>
#include <QVBoxLayout>
namespace netraxis {
namespace {
struct Completion {
    std::shared_ptr<IPortMappingProvider> provider;
    MappingInventory inventory;
    std::optional<MappingLease> lease;
};
QByteArray digest(const QByteArray &text) {
    return QCryptographicHash::hash(text, QCryptographicHash::Sha256).toHex();
}
} // namespace
PortMappingPage::PortMappingPage(RouterCoordinator &coordinator, QWidget *parent,
                                 std::shared_ptr<IGatewayDatagrams> udp,
                                 std::shared_ptr<IRouterHttpClient> http)
    : QWidget(parent), coordinator_(coordinator),
      udp_(udp ? std::move(udp) : std::make_shared<NativeGatewayDatagrams>()),
      http_(http ? std::move(http) : std::make_shared<NativeRouterHttpClient>()) {
    auto *layout = new QVBoxLayout(this);
    status_ = new QLabel;
    status_->setWordWrap(true);
    status_->setTextFormat(Qt::PlainText);
    layout->addWidget(status_);
    auto *help = new QLabel(
        tr("Mapping applies only to this computer on the explicitly authorized native gateway. UPnP uses "
           "unencrypted local SSDP/HTTP. PCP and NAT-PMP cannot list all rules. Finite leases and PCP nonces "
           "are kept for this application session; closing the app or changing context stops renewal. "
           "Existing router rules are never adopted automatically."));
    help->setWordWrap(true);
    layout->addWidget(help);
    auto *form = new QFormLayout;
    protocol_ = new QComboBox;
    protocol_->addItems({"UPnP IGD", "PCP", "NAT-PMP"});
    transport_ = new QComboBox;
    transport_->addItems({"TCP", "UDP"});
    internal_ = new QSpinBox;
    external_ = new QSpinBox;
    for (auto *port : {internal_, external_}) {
        port->setRange(1, 65535);
        port->setValue(8080);
    }
    lifetime_ = new QSpinBox;
    lifetime_->setRange(60, 86400);
    lifetime_->setValue(3600);
    lifetime_->setSuffix(" s");
    form->addRow(tr("Protocol"), protocol_);
    form->addRow(tr("Transport"), transport_);
    form->addRow(tr("Local port"), internal_);
    form->addRow(tr("Requested external port"), external_);
    form->addRow(tr("Finite lease"), lifetime_);
    layout->addLayout(form);
    auto *buttons = new QHBoxLayout;
    const QStringList titles{tr("Discover / read"), tr("Create mapping…"), tr("Renew selected lease"),
                             tr("Delete selected lease…")};
    for (int action = 0; action < titles.size(); ++action) {
        auto *button = new QPushButton(titles[action]);
        buttons->addWidget(button);
        connect(button, &QPushButton::clicked, this, [this, action] { run(action); });
    }
    layout->addLayout(buttons);
    refresh_ = new QCheckBox(tr("Renew this session's owned leases halfway through their lifetime while the "
                                "same network remains authorized"));
    layout->addWidget(refresh_);
    entries_ = new QTableWidget(0, 8);
    entries_->setHorizontalHeaderLabels({tr("Origin / ownership"), tr("Transport"), tr("External"),
                                         tr("Local target"), tr("Lease (s)"), tr("Expires (UTC)"),
                                         tr("State"), tr("Description")});
    entries_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    entries_->setSelectionBehavior(QAbstractItemView::SelectRows);
    entries_->setSelectionMode(QAbstractItemView::SingleSelection);
    entries_->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(entries_);
    connect(protocol_, &QComboBox::currentIndexChanged, this, [this] {
        if (job_)
            coordinator_.tasks().cancel(job_);
        key_.clear();
        provider_.reset();
        inventory_ = {};
        render();
    });
    connect(&coordinator_, &RouterCoordinator::contextInvalidated, this, &PortMappingPage::reset);
    connect(&coordinator_.tasks(), &TaskManager::finished, this,
            [this](quint64 id, const TaskResult &result) {
                if (id != job_)
                    return;
                job_ = 0;
                auto *repository = coordinator_.repository();
                auto call = coordinator_.callFor(router_);
                const bool current = call && capabilityCacheKey(call.value()).text() == key_;
                if (repository && !operation_.isNull())
                    repository->finishRouterOperation(operation_, result && current
                                                                      ? RouterOperationState::Verified
                                                                      : RouterOperationState::Uncertain);
                operation_ = {};
                if (!current) {
                    message_ = tr("The context changed. Any submitted change remains uncertain; it will not "
                                  "be repeated automatically.");
                    render();
                    return;
                }
                if (!result) {
                    message_ = result.error().message;
                    if (action_ >= 2)
                        refresh_->setChecked(false);
                    render();
                    return;
                }
                const auto completion = result.value().value<Completion>();
                provider_ = completion.provider;
                if (action_ == 0)
                    inventory_ = completion.inventory;
                else {
                    for (int i = 0; i < leases_.size(); ++i)
                        if (leases_[i].entry.spec.ownerId == activeOwner_) {
                            leases_.removeAt(i);
                            break;
                        }
                    if (completion.lease)
                        leases_.push_back(*completion.lease);
                }
                message_ = action_ == 0 ? tr("The selected protocol responded. %1").arg(inventory_.limitation)
                                        : tr("The protocol response and supported readback checks completed. "
                                             "Ownership operation: %1")
                                              .arg(activeOwner_.toString(QUuid::WithoutBraces));
                render();
            });
    timer_.setInterval(1000);
    connect(&timer_, &QTimer::timeout, this, [this] {
        if (refresh_->isChecked() && !job_) {
            auto target = coordinator_.gateway(router_);
            if (target)
                for (int i = 0; i < leases_.size(); ++i)
                    if (leases_[i].validFor(target.value()) && leases_[i].renewal.hasExpired() && provider_ &&
                        leases_[i].protocol == provider_->protocol()) {
                        activeOwner_ = leases_[i].entry.spec.ownerId;
                        run(2, true);
                        break;
                    }
        }
    });
    timer_.start();
    render();
}
PortMappingPage::~PortMappingPage() {
    if (job_)
        coordinator_.tasks().cancel(job_);
}
void PortMappingPage::reset() {
    if (job_)
        coordinator_.tasks().cancel(job_);
    provider_.reset();
    leases_.clear();
    inventory_ = {};
    refresh_->setChecked(false);
    message_ = tr("Context changed. Renewal stopped; previously created finite leases may remain until the "
                  "gateway expires them.");
    render();
}
void PortMappingPage::setRouter(const QUuid &router) {
    if (router_ == router)
        return;
    reset();
    router_ = router;
    render();
}
void PortMappingPage::render() {
    QUuid selected;
    auto row = entries_->currentRow();
    if (row >= 0 && entries_->item(row, 0))
        selected = entries_->item(row, 0)->data(Qt::UserRole).toUuid();
    entries_->setRowCount(0);
    auto add = [&](const MappingEntry &entry, const QString &origin, const QString &expiry,
                   const QString &state, const QUuid &owner) {
        int row = entries_->rowCount();
        entries_->insertRow(row);
        QStringList values{origin,
                           entry.spec.transport == Transport::Tcp ? "TCP" : "UDP",
                           entry.externalAddress + ":" + QString::number(entry.spec.externalPort),
                           entry.internalAddress + ":" + QString::number(entry.spec.internalPort),
                           QString::number(entry.spec.lifetimeSeconds),
                           expiry,
                           state,
                           entry.description};
        for (int c = 0; c < values.size(); ++c) {
            auto *item = new QTableWidgetItem(values[c]);
            item->setData(Qt::UserRole, owner);
            item->setToolTip("<qt>" + values[c].toHtmlEscaped() + "</qt>");
            entries_->setItem(row, c, item);
        }
        if (owner == selected && !owner.isNull())
            entries_->selectRow(row);
    };
    for (const auto &entry : inventory_.entries)
        add(entry, tr("Gateway inventory; read only"), {},
            entry.enabled ? tr("Reported enabled") : tr("Reported disabled"), {});
    for (const auto &lease : leases_)
        add(lease.entry, mappingProtocolName(lease.protocol) + tr(" · owned in this session"),
            lease.expiresAt.toUTC().toString(Qt::ISODate),
            lease.expiry.hasExpired() ? tr("Expired; historical") : tr("Last confirmed; gateway may change"),
            lease.entry.spec.ownerId);
    int unresolved = 0;
    if (auto *repository = coordinator_.repository()) {
        auto records = repository->unresolvedRouterOperations(router_);
        if (records)
            unresolved = records.value().size();
    }
    status_->setText(message_ + tr("\nUnresolved durable operations: %1. Uncertain changes require router "
                                   "review; no write retry is automatic.")
                                    .arg(unresolved));
}
void PortMappingPage::run(int action, bool automatic) {
    if (job_)
        return;
    auto target = coordinator_.gateway(router_);
    auto *repository = coordinator_.repository();
    if (!target || !repository) {
        message_ = target ? tr("Storage unavailable.") : target.error().message;
        render();
        return;
    }
    auto protocol = MappingProtocol(protocol_->currentIndex());
    std::optional<MappingLease> lease;
    if (action >= 2) {
        if (!automatic) {
            int row = entries_->currentRow();
            if (row < 0 || !entries_->item(row, 0))
                return;
            activeOwner_ = entries_->item(row, 0)->data(Qt::UserRole).toUuid();
        }
        for (const auto &candidate : leases_)
            if (candidate.entry.spec.ownerId == activeOwner_)
                lease = candidate;
        if (!lease || !lease->validFor(target.value()) || lease->protocol != protocol) {
            message_ = tr("Select a current lease owned by this session and its protocol.");
            render();
            return;
        }
    }
    MappingSpec spec{QUuid::createUuid(), transport_->currentIndex() == 0 ? Transport::Tcp : Transport::Udp,
                     quint16(internal_->value()), quint16(external_->value()), quint32(lifetime_->value())};
    if (action >= 2)
        spec = lease->entry.spec;
    if (action && !provider_) {
        message_ = tr("Discover and read the selected protocol before changing mappings.");
        render();
        return;
    }
    if (!automatic && ((action == 0 && protocol == MappingProtocol::Upnp) || action == 1 || action == 3)) {
        auto detail = action == 0 ? tr("Send one local SSDP discovery request and read HTTP IGD metadata "
                                       "from the selected native gateway?")
                                  : tr("%1 %2 mapping on gateway %3: external port %4 to this computer "
                                       "%5:%6, lease %7 seconds?")
                                        .arg(action == 3 ? tr("Delete") : tr("Create"),
                                             mappingProtocolName(protocol), target.value().gateway.text())
                                        .arg(spec.externalPort)
                                        .arg(target.value().source.text())
                                        .arg(spec.internalPort)
                                        .arg(spec.lifetimeSeconds);
        if (QMessageBox::question(this, tr("Review gateway operation"), detail) != QMessageBox::Yes)
            return;
    }
    key_ = capabilityCacheKey(target.value().call).text();
    activeOwner_ = spec.ownerId;
    action_ = action;
    if (action) {
        auto hash =
            digest((target.value().call.workspace.environmentSignature + "/" +
                    target.value().gateway.text().toUtf8() + "/" + target.value().source.text().toUtf8() +
                    "/" + QByteArray::number(int(protocol)) + "/" + QByteArray::number(int(spec.transport)) +
                    "/" + QByteArray::number(spec.externalPort)));
        if (action == 1) {
            auto unresolved = repository->unresolvedRouterOperations(router_);
            if (!unresolved) {
                message_ = unresolved.error().message;
                render();
                return;
            }
            for (const auto &record : unresolved.value())
                if (record.desiredDigest == hash) {
                    message_ = tr("A previous request for this mapping has an uncertain outcome. Creation "
                                  "was blocked.");
                    render();
                    return;
                }
        }
        const auto now = QDateTime::currentDateTimeUtc();
        operation_ = QUuid::createUuid();
        RouterOperationRecord record{operation_,
                                     router_,
                                     target.value().call.workspace.workspaceId,
                                     "mapping/" + mappingProtocolName(protocol) + "/" +
                                         spec.ownerId.toString(QUuid::WithoutBraces),
                                     digest(key_.toUtf8()),
                                     hash,
                                     RouterOperationState::Planned,
                                     now,
                                     now};
        auto prepared = repository->prepareRouterOperation(record);
        auto started = prepared
                           ? repository->finishRouterOperation(operation_, RouterOperationState::InFlight)
                           : Status::failure(prepared.error());
        if (!started) {
            message_ = started.error().message;
            operation_ = {};
            render();
            return;
        }
    }
    auto job = coordinator_.tasks().submit(
        [target = target.value(), protocol, provider = provider_, udp = udp_, http = http_, action, spec,
         lease](const TaskContext &task) mutable -> TaskResult {
            Completion completion;
            if (action == 0) {
                if (protocol == MappingProtocol::Upnp) {
                    auto service = UpnpMappingProvider::discover(target, *udp, *http, task);
                    if (!service)
                        return TaskResult::failure(service.error());
                    provider = std::make_shared<UpnpMappingProvider>(service.value(), target, http);
                } else
                    provider = std::make_shared<UdpMappingProvider>(protocol, udp);
                auto inventory = provider->inventory(target, task);
                if (!inventory)
                    return TaskResult::failure(inventory.error());
                completion.inventory = inventory.value();
            } else if (action == 3) {
                auto removed = provider->remove(target, *lease, task);
                if (!removed)
                    return TaskResult::failure(removed.error());
            } else {
                auto changed = action == 1 ? provider->create(target, spec, task)
                                           : provider->renew(target, *lease, task);
                if (!changed)
                    return TaskResult::failure(changed.error());
                completion.lease = changed.value();
            }
            completion.provider = provider;
            return TaskResult::success(QVariant::fromValue(completion));
        },
        action == 0 ? 10000 : 15000);
    if (job) {
        job_ = job.value();
        message_ = tr("Gateway operation pending…");
    } else {
        if (!operation_.isNull())
            repository->finishRouterOperation(operation_, RouterOperationState::Uncertain);
        operation_ = {};
        message_ = job.error().message;
    }
    render();
}
} // namespace netraxis
