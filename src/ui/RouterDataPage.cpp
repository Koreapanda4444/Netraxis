#include "RouterDataPage.h"
#include "routers/OpenWrtAdapter.h"
#include <QJsonDocument>
#include <QMessageBox>
#include <QComboBox>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <chrono>
namespace netraxis {
namespace {
void rows(QTreeWidgetItem *parent, const QString &name, const QJsonValue &value, int &count, int depth = 0) {
    if (++count > 4000 || depth > 14)
        return;
    auto *item = new QTreeWidgetItem(parent);
    item->setText(0, name);
    if (value.isObject()) {
        auto object = value.toObject();
        for (auto it = object.begin(); it != object.end(); ++it)
            rows(item, it.key(), it.value(), count, depth + 1);
    } else if (value.isArray()) {
        int index = 0;
        for (const auto &entry : value.toArray())
            rows(item, QString::number(++index), entry, count, depth + 1);
    } else
        item->setText(1, value.isString()   ? value.toString()
                         : value.isBool()   ? (value.toBool() ? "Yes" : "No")
                         : value.isDouble() ? QString::number(value.toDouble(), 'g', 16)
                                            : "Unreported");
    item->setToolTip(1, "<qt>" + item->text(1).toHtmlEscaped() + "</qt>");
}
} // namespace
RouterDataPage::RouterDataPage(RouterCoordinator &coordinator, QWidget *parent)
    : QWidget(parent), coordinator_(coordinator) {
    auto *layout = new QVBoxLayout(this);
    status_ = new QLabel(tr("Log in to an OpenWrt profile, then select a device-reported view. Persistent "
                            "configuration and runtime state are separate. Secret options are excluded."));
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    layout->addWidget(status_);
    auto *actions = new QHBoxLayout;
    resourceChoice_ = new QComboBox;
    const QVector<QPair<QString, QString>> resources{
        {tr("System runtime"), "system"},
        {tr("WAN/LAN and interface runtime"), "interfaces"},
        {tr("Runtime routes"), "routes"},
        {tr("Persistent network and configured routes"), "network"},
        {tr("DHCP pools"), "dhcp-pools"},
        {tr("Reported DHCP leases"), "dhcp-leases"},
        {tr("Configured DHCP reservations"), "reservations"},
        {tr("Configured interface DNS"), "dns"},
        {tr("NAT / port forwards and reported zones"), "nat"},
        {tr("Firewall rules and reported zones"), "firewall"},
        {tr("Wireless configuration; passwords excluded"), "wifi"}};
    for (const auto &resource : resources)
        resourceChoice_->addItem(resource.first, resource.second);
    actions->addWidget(resourceChoice_);
    auto *read = new QPushButton(tr("Read selected view"));
    actions->addWidget(read);
    layout->addLayout(actions);
    data_ = new QTreeWidget;
    data_->setHeaderLabels({tr("Reported field"), tr("Value")});
    data_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    data_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(data_);
    connect(read, &QPushButton::clicked, this, &RouterDataPage::refresh);
    connect(&coordinator_, &RouterCoordinator::contextInvalidated, this, &RouterDataPage::clear);
    auto *recover = new QPushButton(tr("Check unresolved rollback state"));
    layout->addWidget(recover);
    connect(recover, &QPushButton::clicked, this, &RouterDataPage::recovery);
    connect(&coordinator_.tasks(), &TaskManager::finished, this, &RouterDataPage::completed);
}
RouterDataPage::~RouterDataPage() {
    if (job_)
        coordinator_.tasks().cancel(job_);
}
void RouterDataPage::clear() {
    if (job_)
        coordinator_.tasks().cancel(job_);
    if (!operation_.isNull())
        if (auto *repository = coordinator_.repository())
            repository->finishRouterOperation(operation_, RouterOperationState::Uncertain);
    operation_ = {};
    job_ = 0;
    key_.clear();
    data_->clear();
    status_->setText(tr("The context changed. Read this view again in the current session."));
}
void RouterDataPage::setRouter(const QUuid &router) {
    if (router_ != router) {
        clear();
        router_ = router;
    }
}
void RouterDataPage::refresh() {
    if (job_)
        return;
    auto call = coordinator_.callFor(router_);
    if (!call) {
        status_->setText(call.error().message);
        return;
    }
    if (call.value().profile.adapterId != "openwrt") {
        status_->setText(
            tr("This device view requires the OpenWrt adapter. Unsupported vendors have no fallback."));
        return;
    }
    auto handle = coordinator_.registry().find("openwrt");
    if (!handle)
        return;
    mode_ = 0;
    resource_ = resourceChoice_->currentData().toString();
    key_ = capabilityCacheKey(call.value()).text();
    auto job = coordinator_.tasks().submit(
        [call = call.value(), handle = handle.value(),
         resource = resource_](const TaskContext &task) -> TaskResult {
            std::unique_lock<std::timed_mutex> gate(*handle.gate, std::defer_lock);
            while (!gate.try_lock_for(std::chrono::milliseconds(25))) {
                auto ready = task.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
            }
            auto result = handle.adapter->read(call, resource, task);
            return result ? TaskResult::success(result.value()) : TaskResult::failure(result.error());
        },
        10000);
    if (job) {
        job_ = job.value();
        status_->setText(tr("Reading the selected documented API view…"));
    } else
        status_->setText(job.error().message);
}
} // namespace netraxis
namespace netraxis {
void RouterDataPage::completed(quint64 id, const TaskResult &result) {
    if (id != job_)
        return;
    job_ = 0;
    auto *repository = coordinator_.repository();
    auto call = coordinator_.callFor(router_);
    bool current = call && capabilityCacheKey(call.value()).text() == key_;
    if (mode_ == 2 && repository && !operation_.isNull())
        repository->finishRouterOperation(operation_, result && current ? RouterOperationState::Verified
                                                                        : RouterOperationState::Uncertain);
    operation_ = {};
    if (!current)
        return;
    if (!result) {
        if (mode_ != 1)
            data_->clear();
        coordinator_.sessions().operationFailed(call.value(), result.error());
        status_->setText(result.error().message);
        return;
    }
    if (mode_ == 1) {
        const auto plan = result.value().value<OpenWrtChangePlan>();
        if (plan.target != openWrtTarget(call.value()))
            return;
        QMessageBox review(this);
        review.setWindowTitle(tr("Review OpenWrt change"));
        review.setTextFormat(Qt::PlainText);
        review.setStandardButtons(QMessageBox::Apply | QMessageBox::Cancel);
        review.setDefaultButton(QMessageBox::Cancel);
        review.setText(
            tr("Router: %1\nResource: %2 · Operation: %3\nSection: %4\n\nBefore:\n%5\nPatch (unspecified "
               "options are preserved):\n%6\n\nApply once with a 90-second router rollback window? "
               "Confirmation follows configuration readback, plus wireless runtime readback for Wi-Fi. "
               "Wi-Fi/DNS changes can disconnect access. Traffic effects and complete guest isolation are "
               "not independently proven; physical-router behavior is unverified.")
                .arg(call.value().profile.endpoint.toDisplayString(), plan.resource, plan.action,
                     plan.section,
                     QString::fromUtf8(QJsonDocument(plan.before).toJson(QJsonDocument::Indented)),
                     QString::fromUtf8(QJsonDocument(plan.after).toJson(QJsonDocument::Indented))));
        if (review.exec() == QMessageBox::Apply)
            apply(plan);
        else
            status_->setText(tr("Preview cancelled. No change was submitted."));
        return;
    }
    if (mode_ == 3) {
        int reverted = 0;
        for (const auto &value : result.value().toList())
            if (repository &&
                repository->finishRouterOperation(value.toUuid(), RouterOperationState::Reverted))
                ++reverted;
        status_->setText(tr("Observed the original configuration for %1 unresolved operations and marked "
                            "them reverted. Others remain uncertain; no remote mutation was sent.")
                             .arg(reverted));
        return;
    }
    data_->clear();
    int count = 0;
    rows(data_->invisibleRootItem(), resource_, result.value().toJsonObject(), count);
    data_->expandToDepth(1);
    status_->setText(
        mode_ == 2
            ? tr("Configuration readback verified and rollback window confirmed. Traffic effectiveness "
                 "remains unverified.")
            : tr("Device-reported view: %1 · Observed: %2 · %3")
                  .arg(resource_, QDateTime::currentDateTimeUtc().toString(Qt::ISODate),
                       count >= 4000 ? tr("Display capped at 4000 fields")
                                     : tr("Secret options excluded; client online status is not inferred")));
    coordinator_.sessions().synchronized(router_, QDateTime::currentDateTimeUtc());
    if (mode_ == 2)
        coordinator_.diagnose(router_);
}
void RouterDataPage::preview(const RouterSettingSchema &schema, const QJsonObject &values) {
    if (job_) {
        status_->setText(tr("Wait for the pending device operation."));
        return;
    }
    auto call = coordinator_.callFor(router_);
    if (!call) {
        status_->setText(call.error().message);
        return;
    }
    if (call.value().profile.adapterId != "openwrt" || schema.adapterId != "openwrt")
        return;
    auto handle = coordinator_.registry().find("openwrt");
    if (!handle)
        return;
    auto adapter = std::dynamic_pointer_cast<OpenWrtAdapter>(handle.value().adapter);
    if (!adapter)
        return;
    key_ = capabilityCacheKey(call.value()).text();
    mode_ = 1;
    auto job = coordinator_.tasks().submit(
        [call = call.value(), adapter, gate = handle.value().gate, schemaId = schema.id,
         values](const TaskContext &task) -> TaskResult {
            std::unique_lock<std::timed_mutex> lock(*gate, std::defer_lock);
            while (!lock.try_lock_for(std::chrono::milliseconds(25))) {
                auto ready = task.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
            }
            auto plan = adapter->preview(call, schemaId, values, task);
            return plan ? TaskResult::success(QVariant::fromValue(plan.value()))
                        : TaskResult::failure(plan.error());
        },
        15000);
    if (job) {
        job_ = job.value();
        status_->setText(tr("Reading current state and permissions for an approval preview…"));
    } else
        status_->setText(job.error().message);
}
void RouterDataPage::apply(const OpenWrtChangePlan &plan) {
    auto call = coordinator_.callFor(router_);
    auto *repository = coordinator_.repository();
    if (!call || !repository || plan.target != openWrtTarget(call.value()) || plan.expiry.hasExpired()) {
        status_->setText(tr("The approved preview is no longer current."));
        return;
    }
    auto unresolved = repository->unresolvedRouterOperations(router_);
    if (!unresolved) {
        status_->setText(unresolved.error().message);
        return;
    }
    for (const auto &record : unresolved.value())
        if (record.resource.startsWith("openwrt/")) {
            status_->setText(tr("A previous OpenWrt change is unresolved. Check rollback state or review the "
                                "router before another apply."));
            return;
        }
    auto handle = coordinator_.registry().find("openwrt");
    if (!handle)
        return;
    auto now = QDateTime::currentDateTimeUtc();
    auto record = RouterOperationRecord{plan.id,
                                        router_,
                                        call.value().workspace.workspaceId,
                                        "openwrt/" + plan.config + "/" +
                                            QString::fromLatin1(openWrtRecoveryScope(call.value())),
                                        plan.configDigest,
                                        openWrtConfigDigest(plan.values),
                                        RouterOperationState::Planned,
                                        now,
                                        now};
    auto prepared = repository->prepareRouterOperation(record);
    if (!prepared || prepared.value().state != RouterOperationState::Planned) {
        status_->setText(tr("This approval was already used or could not be recorded."));
        return;
    }
    auto started = repository->finishRouterOperation(record.id, RouterOperationState::InFlight);
    if (!started) {
        status_->setText(started.error().message);
        return;
    }
    operation_ = plan.id;
    mode_ = 2;
    key_ = capabilityCacheKey(call.value()).text();
    resource_ = plan.resource;
    auto job = coordinator_.tasks().submit(
        [call = call.value(), handle = handle.value(), plan](const TaskContext &task) -> TaskResult {
            std::unique_lock<std::timed_mutex> lock(*handle.gate, std::defer_lock);
            while (!lock.try_lock_for(std::chrono::milliseconds(25))) {
                auto ready = task.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
            }
            auto result = handle.adapter->write(
                call, {plan.resource, "openwrt." + plan.resource, plan.values, plan.id}, task);
            return result ? TaskResult::success(result.value()) : TaskResult::failure(result.error());
        },
        20000);
    if (job) {
        job_ = job.value();
        status_->setText(tr("Applying once; confirmation requires verified readback…"));
    } else {
        repository->finishRouterOperation(operation_, RouterOperationState::Uncertain);
        operation_ = {};
        status_->setText(job.error().message);
    }
}
void RouterDataPage::recovery() {
    if (job_)
        return;
    auto call = coordinator_.callFor(router_);
    auto *repository = coordinator_.repository();
    if (!call || !repository)
        return;
    auto unresolved = repository->unresolvedRouterOperations(router_);
    if (!unresolved) {
        status_->setText(unresolved.error().message);
        return;
    }
    auto handle = coordinator_.registry().find("openwrt");
    if (!handle)
        return;
    auto adapter = std::dynamic_pointer_cast<OpenWrtAdapter>(handle.value().adapter);
    if (!adapter)
        return;
    QVector<RouterOperationRecord> records;
    for (const auto &record : unresolved.value()) {
        auto parts = record.resource.split('/');
        if (parts.size() == 3 && parts[0] == "openwrt" &&
            parts[2].toLatin1() == openWrtRecoveryScope(call.value()) &&
            record.workspaceId == call.value().workspace.workspaceId &&
            record.createdAt.addSecs(100) < QDateTime::currentDateTimeUtc())
            records << record;
        if (records.size() >= 16)
            break;
    }
    if (records.isEmpty()) {
        status_->setText(tr("No eligible unresolved operations in this exact approved context. Recovery "
                            "checks wait at least 100 seconds after submission."));
        return;
    }
    mode_ = 3;
    key_ = capabilityCacheKey(call.value()).text();
    auto job = coordinator_.tasks().submit(
        [call = call.value(), adapter, gate = handle.value().gate,
         records](const TaskContext &task) -> TaskResult {
            std::unique_lock<std::timed_mutex> lock(*gate, std::defer_lock);
            while (!lock.try_lock_for(std::chrono::milliseconds(25))) {
                auto ready = task.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
            }
            QVariantList reverted;
            QMap<QString, QByteArray> digests;
            for (const auto &record : records) {
                auto config = record.resource.split('/')[1];
                if (!digests.contains(config)) {
                    auto value = adapter->configurationDigest(call, config, task);
                    if (!value)
                        return TaskResult::failure(value.error());
                    digests.insert(config, value.value());
                }
                if (digests.value(config) == record.targetDigest)
                    reverted << record.id;
            }
            return TaskResult::success(reverted);
        },
        10000);
    if (job) {
        job_ = job.value();
        status_->setText(
            tr("Reading configuration digests to check whether rollback restored the original state…"));
    }
}
} // namespace netraxis
