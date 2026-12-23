#include "RouterDataPage.h"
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
    connect(
        &coordinator_.tasks(), &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
            if (id != job_)
                return;
            job_ = 0;
            auto call = coordinator_.callFor(router_);
            if (!call || capabilityCacheKey(call.value()).text() != key_)
                return;
            if (!result) {
                data_->clear();
                coordinator_.sessions().operationFailed(call.value(), result.error());
                status_->setText(result.error().message);
                return;
            }
            data_->clear();
            int count = 0;
            rows(data_->invisibleRootItem(), resource_, result.value().toJsonObject(), count);
            data_->expandToDepth(1);
            status_->setText(tr("Device-reported view: %1 · Observed: %2 · %3")
                                 .arg(resource_, QDateTime::currentDateTimeUtc().toString(Qt::ISODate),
                                      count >= 4000
                                          ? tr("Display capped at 4000 fields")
                                          : tr("Secret options excluded; no client online status inferred")));
            coordinator_.sessions().synchronized(router_, QDateTime::currentDateTimeUtc());
        });
}
RouterDataPage::~RouterDataPage() {
    if (job_)
        coordinator_.tasks().cancel(job_);
}
void RouterDataPage::clear() {
    if (job_)
        coordinator_.tasks().cancel(job_);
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
