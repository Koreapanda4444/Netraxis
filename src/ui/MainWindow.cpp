#include "MainWindow.h"
#include "PlatformStatusPage.h"
#include "StatusSurface.h"
#include "StorageControls.h"
#include "WorkspacePage.h"
#include "DevicesPage.h"
#include "RouterPage.h"
#include "TopologyPage.h"
#include "ServicesPage.h"
#include "VerificationPage.h"
#include <QTabWidget>
#include "core/Paths.h"
#include "platform/SystemInfo.h"
#include <QCloseEvent>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTemporaryFile>
#include <QVBoxLayout>
namespace netraxis {
MainWindow::MainWindow(TaskManager &tasks, SettingsStore &store, RuntimeSettings &settings)
    : tasks_(tasks), store_(store), settings_(settings) {
    setWindowTitle("Netraxis");
    resize(1060, 720);
    setMinimumSize(700, 480);
    auto *split = new QSplitter(this);
    auto *nav = new QListWidget(split);
    nav->setObjectName("navigation");
    nav->addItems({tr("Overview"), tr("Workspaces"), tr("Devices"), tr("Routers"), tr("Topology"),
                   tr("Services"), tr("Diagnostics"), tr("Settings")});
    nav->setMinimumWidth(140);
    workspaceSession_ = new WorkspaceSession(this);
    auto *pages = new QStackedWidget(split);
    pages->addWidget(overview());
    workspaces_ = new WorkspacePage;
    workspaces_->setSession(workspaceSession_);
    connect(workspaces_, &WorkspacePage::refreshRequested, this, [this] {
        auto *page = findChild<PlatformStatusPage *>();
        if (page)
            page->refresh();
    });
    pages->addWidget(workspaces_);
    lan_ = new LanController(tasks_, *workspaceSession_, this);
    devices_ = new DevicesPage(*lan_);
    auto *platformPage = findChild<PlatformStatusPage *>();
    connect(platformPage, &PlatformStatusPage::snapshotAvailable, lan_, &LanController::observe);
    connect(lan_, &LanController::platformRefreshRequested, platformPage, &PlatformStatusPage::refresh);
    pages->addWidget(devices_);
    routerCoordinator_ = new RouterCoordinator(tasks_, *lan_, this);
    routers_ = new RouterPage(*routerCoordinator_);
    pages->addWidget(routers_);
    topology_ = new TopologyPage(*lan_, *routerCoordinator_);
    connect(topology_, &TopologyPage::platformRefreshRequested, platformPage, &PlatformStatusPage::refresh);
    pages->addWidget(topology_);
    services_ = new ServicesPage(*topology_);
    auto *serviceScroll = new QScrollArea;
    serviceScroll->setWidgetResizable(true);
    serviceScroll->setFrameShape(QFrame::NoFrame);
    serviceScroll->setWidget(services_);
    pages->addWidget(serviceScroll);
    auto *diagnosticPage = diagnostics();
    pages->addWidget(diagnosticPage);
    connect(services_, &ServicesPage::verifyRequested, this, [this, pages, nav, diagnosticPage](QUuid id) {
        verification_->selectService(id);
        nav->setCurrentRow(pages->indexOf(diagnosticPage));
    });
    pages->addWidget(settingsPage());
    split->setStretchFactor(1, 1);
    split->setSizes({180, 880});
    setCentralWidget(split);
    connect(nav, &QListWidget::currentRowChanged, pages, &QStackedWidget::setCurrentIndex);
    nav->setCurrentRow(0);
    auto *pending = new QLabel(this);
    statusBar()->addPermanentWidget(pending);
    connect(&tasks_, &TaskManager::pendingChanged, this,
            [pending](int count) { pending->setText(tr("Background tasks: %1").arg(count)); });
    pending->setText(tr("Background tasks: 0"));
    connect(&tasks_, &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        if (id != diagnosticTask_)
            return;
        diagnosticTask_ = 0;
        diagnosticResult_->setText(result ? result.value().toString() : result.error().message);
    });
    if (!settings_.geometry.isEmpty())
        restoreGeometry(settings_.geometry);
}
QWidget *MainWindow::overview() {
    auto *page = new QWidget;
    auto *layout = new QFormLayout(page);
    const auto system = SystemInfo::current();
    layout->addRow(new QLabel(tr("<h2>Overview</h2>")));
    layout->addRow(tr("Operating system"), new QLabel(system.os));
    layout->addRow(tr("Kernel"), new QLabel(system.kernel));
    layout->addRow(tr("Architecture"), new QLabel(system.architecture));
    auto *platform = new PlatformStatusPage(tasks_, settings_.timeoutMs, page);
    layout->addRow(platform);
    connect(platform, &PlatformStatusPage::snapshotAvailable, workspaceSession_, &WorkspaceSession::observe);
    connect(platform, &PlatformStatusPage::observationsInvalidated, workspaceSession_,
            &WorkspaceSession::invalidate);
    connect(this, &MainWindow::settingsChanged, platform,
            [this, platform] { platform->setTimeout(settings_.timeoutMs); });
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidget(page);
    return scroll;
}
QWidget *MainWindow::diagnostics() {
    auto *page = new QWidget;
    auto *layout = new QVBoxLayout(page);
    layout->addWidget(new QLabel(tr("<h2>Application diagnostics</h2>")));
    auto *start = new QPushButton(tr("Check application storage"));
    auto *cancel = new QPushButton(tr("Cancel check"));
    diagnosticResult_ = new QLabel(tr("No check has run."));
    diagnosticResult_->setWordWrap(true);
    diagnosticResult_->setTextFormat(Qt::PlainText);
    layout->addWidget(start);
    layout->addWidget(cancel);
    layout->addWidget(diagnosticResult_);
    layout->addStretch();
    connect(start, &QPushButton::clicked, this, [this] {
        if (diagnosticTask_)
            return;
        auto job = tasks_.submit(
            [](const TaskContext &context) -> TaskResult {
                auto ready = context.check();
                if (!ready)
                    return TaskResult::failure(ready.error());
                auto path = dataDirectory();
                if (!path)
                    return TaskResult::failure(path.error());
                QTemporaryFile file(path.value() + "/check-XXXXXX");
                if (!file.open() || file.write("Netraxis") != 8 || !file.flush() || !file.seek(0) ||
                    file.readAll() != "Netraxis")
                    return TaskResult::failure(
                        {ErrorCode::Storage, "Application storage check failed.", true, "diagnostics"});
                return TaskResult::success(QString("Application storage is readable and writable. Network "
                                                   "connectivity remains unverified."));
            },
            settings_.timeoutMs);
        if (job) {
            diagnosticTask_ = job.value();
            diagnosticResult_->setText(tr("Checking…"));
        } else
            showError(job.error());
    });
    connect(cancel, &QPushButton::clicked, this, [this] {
        if (diagnosticTask_)
            tasks_.cancel(diagnosticTask_);
    });
    auto *tabs = new QTabWidget;
    verification_ = new VerificationPage(tasks_, *lan_);
    auto *platform = findChild<PlatformStatusPage *>();
    connect(platform, &PlatformStatusPage::snapshotAvailable, verification_, &VerificationPage::observe);
    connect(platform, &PlatformStatusPage::observationsInvalidated, verification_,
            [this](const QString &) { verification_->invalidate(); });
    connect(verification_, &VerificationPage::refreshRequested, platform, &PlatformStatusPage::refresh);
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setWidget(verification_);
    scroll->setFrameShape(QFrame::NoFrame);
    tabs->addTab(scroll, tr("Network and assertions"));
    tabs->addTab(page, tr("Application storage"));
    return tabs;
}
QWidget *MainWindow::settingsPage() {
    auto *page = new QWidget;
    auto *form = new QFormLayout(page);
    form->addRow(new QLabel(tr("<h2>Settings</h2>")));
    auto spin = [page](int min, int max, int value) {
        auto *s = new QSpinBox(page);
        s->setRange(min, max);
        s->setValue(value);
        return s;
    };
    auto *workers = spin(1, 16, settings_.workerLimit);
    auto *timeout = spin(500, 120000, settings_.timeoutMs);
    auto *retention = spin(1, 3650, settings_.retentionDays);
    auto *budget = spin(16, 4096, settings_.storageMiB);
    timeout->setSuffix(tr(" ms"));
    retention->setSuffix(tr(" days"));
    budget->setSuffix(tr(" MiB"));
    auto *level = new QComboBox(page);
    level->addItems({tr("Debug"), tr("Info"), tr("Warning"), tr("Error")});
    level->setCurrentIndex(int(settings_.logLevel));
    form->addRow(tr("Concurrent tasks"), workers);
    form->addRow(tr("Operation timeout"), timeout);
    form->addRow(tr("Observation retention"), retention);
    form->addRow(tr("Observation budget"), budget);
    form->addRow(tr("Log level"), level);
    auto *save = new QPushButton(tr("Save settings"));
    form->addRow(save);
    connect(save, &QPushButton::clicked, this, [=, this] {
        auto next = settings_;
        next.workerLimit = workers->value();
        next.timeoutMs = timeout->value();
        next.retentionDays = retention->value();
        next.storageMiB = budget->value();
        next.logLevel = static_cast<LogLevel>(level->currentIndex());
        next.geometry = saveGeometry();
        auto stored = store_.save(next);
        if (!stored) {
            showError(stored.error());
            return;
        }
        settings_ = next;
        tasks_.setConcurrency(next.workerLimit);
        emit settingsChanged();
        statusBar()->showMessage(tr("Settings saved."), 4000);
    });
    storage_ = new StorageControls(tasks_, settings_, page);
    form->addRow(storage_);
    connect(storage_, &StorageControls::busyChanged, workspaces_, &QWidget::setDisabled);
    connect(storage_, &StorageControls::busyChanged, workspaceSession_, &WorkspaceSession::setPaused);
    connect(storage_, &StorageControls::busyChanged, lan_, &LanController::setPaused);
    connect(storage_, &StorageControls::busyChanged, devices_, &QWidget::setDisabled);
    connect(storage_, &StorageControls::busyChanged, routers_, &QWidget::setDisabled);
    connect(storage_, &StorageControls::dataChanged, devices_, &DevicesPage::reload);
    connect(storage_, &StorageControls::dataChanged, workspaces_, &WorkspacePage::reload);
    connect(storage_, &StorageControls::dataDeleted, this, &MainWindow::dataDeleted);
    connect(storage_, &StorageControls::busyChanged, services_, &QWidget::setDisabled);
    connect(storage_, &StorageControls::busyChanged, verification_, &QWidget::setDisabled);
    connect(storage_, &StorageControls::busyChanged, verification_, [this](bool busy) {
        if (busy)
            verification_->invalidate();
        else
            verification_->reload();
    });
    connect(storage_, &StorageControls::dataDeleted, verification_, &VerificationPage::clearSavedData);
    connect(services_, &ServicesPage::busyChanged, storage_, &StorageControls::setNetworkChangeActive);
    connect(services_, &ServicesPage::busyChanged, workspaces_, &QWidget::setDisabled);
    connect(services_, &ServicesPage::busyChanged, routers_, &QWidget::setDisabled);
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    scroll->setWidget(page);
    return scroll;
}
void MainWindow::setObservationStore(SqliteStore *store) {
    topology_->setStore(store);
    services_->setStore(store);
    verification_->setStore(store);
}
void MainWindow::setDatabasePath(const QString &path) { storage_->setDatabasePath(path); }
void MainWindow::setRepository(CoreRepository *repository) {
    workspaceSession_->setRepository(repository);
    workspaces_->setRepository(repository);
    lan_->setRepository(repository);
}
void MainWindow::showError(const Error &error) {
    auto *message =
        new QMessageBox(QMessageBox::Warning, tr("Netraxis"), QString(), QMessageBox::Close, this);
    message->setAttribute(Qt::WA_DeleteOnClose);
    message->setTextFormat(Qt::PlainText);
    message->setText(error.message);
    message->open();
}
void MainWindow::closeEvent(QCloseEvent *event) {
    if (store_.load()) {
        auto next = settings_;
        next.geometry = saveGeometry();
        auto stored = store_.save(next);
        if (!stored)
            showError(stored.error());
    }
    QMainWindow::closeEvent(event);
}
} // namespace netraxis
