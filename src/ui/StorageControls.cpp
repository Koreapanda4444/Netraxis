#include "StorageControls.h"
#include "storage/Maintenance.h"
#include "storage/Schema.h"
#include "storage/CoreRepository.h"
#include "platform/base/CredentialStore.h"
#include <QSet>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>
namespace netraxis {
StorageControls::StorageControls(TaskManager &tasks, RuntimeSettings &settings, QWidget *parent)
    : QWidget(parent), tasks_(tasks), settings_(settings) {
    auto *layout = new QVBoxLayout(this);
    message_ =
        new QLabel(tr("Automatic cleanup is inactive until valid settings and storage are available."));
    message_->setWordWrap(true);
    message_->setTextFormat(Qt::PlainText);
    clean_ = new QPushButton(tr("Clean old observations"));
    clear_ = new QPushButton(tr("Delete saved networks"));
    layout->addWidget(message_);
    layout->addWidget(clean_);
    layout->addWidget(clear_);
    setEnabled(false);
    connect(clean_, &QPushButton::clicked, this, &StorageControls::cleanNow);
    connect(clear_, &QPushButton::clicked, this, [this] {
        if (QMessageBox::warning(
                this, tr("Delete saved networks"),
                tr("Delete all saved workspaces, hosts, devices, observation history and publication ownership records, "
                   "referenced router credentials and migration backups? Remote mappings and firewall rules remain configured. Close managed services first to retain safe cleanup. This cannot be undone."),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
            run(true);
    });
    timer_.setInterval(15 * 60 * 1000);
    connect(&timer_, &QTimer::timeout, this, &StorageControls::cleanNow);
    connect(&tasks_, &TaskManager::finished, this, [this](quint64 id, const TaskResult &result) {
        if (id != task_)
            return;
        task_ = 0;
        setEnabled(!path_.isEmpty());
        emit busyChanged(false);
        message_->setText(result ? result.value().toString() : result.error().message);
        if (result) {
            emit dataChanged();
            if (deleting_)
                emit dataDeleted();
        }
    });
}
void StorageControls::setDatabasePath(const QString &path) {
    path_ = path;
    setEnabled(!path_.isEmpty() && !task_);
    if (path_.isEmpty()) {
        timer_.stop();
        return;
    }
    timer_.start();
    QTimer::singleShot(0, this, &StorageControls::cleanNow);
}
void StorageControls::cleanNow() { run(false); }
void StorageControls::setNetworkChangeActive(bool active) {
    networkChangeActive_=active;
    clean_->setEnabled(!active&&!task_&&!path_.isEmpty());
    clear_->setEnabled(!active&&!task_&&!path_.isEmpty());
}
void StorageControls::run(bool clear) {
    if (task_ || networkChangeActive_ || path_.isEmpty())
        return;
    const auto path = path_;
    const auto settings = settings_;
    auto job = tasks_.submit(
        [path, settings, clear](const TaskContext &context) -> TaskResult {
            auto valid = settings.validate();
            if (!valid)
                return TaskResult::failure(valid.error());
            auto ready = context.check();
            if (!ready)
                return TaskResult::failure(ready.error());
            SqliteStore store;
            auto opened = store.open(path);
            if (!opened)
                return TaskResult::failure(opened.error());
            auto schema = Schema::migrate(store);
            if (!schema)
                return TaskResult::failure(schema.error());
            if (clear) {
                CoreRepository repository(store);
                auto routers = repository.registeredRouters();
                if (!routers)
                    return TaskResult::failure(routers.error());
                QSet<QUuid> references;
                for (const auto &router : routers.value())
                    if (!router.credentialRef.isEmpty()) {
                        QUuid reference(router.credentialRef);
                        if (reference.isNull())
                            return TaskResult::failure(
                                {ErrorCode::CorruptData,
                                 "A stored credential reference is invalid. Review the router profile first.",
                                 false, "storage_controls"});
                        references.insert(reference);
                    }
                if (!references.isEmpty()) {
                    auto vault = createCredentialStore();
                    if (!vault)
                        return TaskResult::failure(vault.error());
                    for (const auto &reference : references) {
                        auto removed = vault.value()->remove(reference, context);
                        if (!removed)
                            return TaskResult::failure(removed.error());
                    }
                }
            }
            auto result = clear ? Maintenance::clear(store, context)
                                : Maintenance::clean(store, settings.retentionDays,
                                                     qint64(settings.storageMiB) * 1024 * 1024, context);
            return result
                       ? TaskResult::success(
                             clear ? QString("Saved network records and migration backups were deleted.")
                                   : QString("Observation cleanup completed. Saved profiles were preserved."))
                       : TaskResult::failure(result.error());
        },
        120000);
    if (!job) {
        message_->setText(job.error().message);
        return;
    }
    task_ = job.value();
    deleting_ = clear;
    setEnabled(false);
    emit busyChanged(true);
    message_->setText(clear ? tr("Deleting saved network data…") : tr("Cleaning observations…"));
}
} // namespace netraxis
