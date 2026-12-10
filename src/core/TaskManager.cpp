#include "TaskManager.h"
#include <QRunnable>
#include <QThread>
namespace netraxis {
Status TaskContext::check() const {
    if (token_->load())
        return Status::failure({ErrorCode::Cancelled, "Operation cancelled.", false, "task"});
    if (deadline_.hasExpired())
        return Status::failure({ErrorCode::Timeout, "Operation timed out.", true, "task"});
    return success();
}
TaskManager::TaskManager(QObject *parent) : QObject(parent) {
    pool_.setMaxThreadCount(4);
    qRegisterMetaType<TaskResult>();
}
TaskManager::~TaskManager() {
    shutdown();
}
Status TaskManager::setConcurrency(int limit) {
    if (QThread::currentThread() != thread() || limit < 1 || limit > 16)
        return Status::failure({ErrorCode::InvalidInput, "Invalid concurrency limit.", false, "task"});
    pool_.setMaxThreadCount(limit);
    return success();
}
Result<quint64> TaskManager::submit(Work work, int timeoutMs) {
    if (QThread::currentThread() != thread() || !work || timeoutMs < 1 || timeoutMs > 120000)
        return Result<quint64>::failure({ErrorCode::InvalidInput, "Invalid task request.", false, "task"});
    if (!accepting_ || tokens_.size() >= 64)
        return Result<quint64>::failure(
            {ErrorCode::Conflict, "Task queue is full or shutting down.", true, "task"});
    auto token = std::make_shared<std::atomic_bool>(false);
    const auto id = next_++;
    tokens_.insert(id, token);
    TaskContext context(token, QDeadlineTimer(timeoutMs));
    pool_.start(QRunnable::create([this, id, context, work = std::move(work)] {
        auto run = [&]() -> TaskResult {
            auto ready = context.check();
            if (!ready)
                return TaskResult::failure(ready.error());
            try {
                auto result = work(context);
                ready = context.check();
                return ready ? result : TaskResult::failure(ready.error());
            } catch (...) {
                return TaskResult::failure(
                    {ErrorCode::Internal, "Background operation failed.", false, "task"});
            }
        };
        auto result = run();
        QMetaObject::invokeMethod(
            this,
            [this, id, result = std::move(result)] {
                if (!tokens_.remove(id))
                    return;
                emit pendingChanged(pendingCount());
                emit finished(id, result);
            },
            Qt::QueuedConnection);
    }));
    emit pendingChanged(pendingCount());
    return Result<quint64>::success(id);
}
void TaskManager::cancel(quint64 id) {
    if (QThread::currentThread() == thread() && tokens_.contains(id))
        tokens_[id]->store(true);
}
void TaskManager::shutdown() {
    if (!accepting_)
        return;
    accepting_ = false;
    for (const auto &token : std::as_const(tokens_))
        token->store(true);
    pool_.waitForDone();
    tokens_.clear();
    emit pendingChanged(0);
}
} // namespace netraxis
