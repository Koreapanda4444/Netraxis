#pragma once
#include "Result.h"
#include <QDeadlineTimer>
#include <QHash>
#include <QObject>
#include <QThreadPool>
#include <QVariant>
#include <atomic>
#include <functional>
#include <memory>
namespace netraxis {
class TaskContext final {
  public:
    TaskContext(std::shared_ptr<std::atomic_bool> token, QDeadlineTimer deadline)
        : token_(std::move(token)), deadline_(deadline) {}
    Status check() const;
    TaskContext bounded(qint64 timeoutMs) const {
        const auto remaining = remainingTimeMs();
        return TaskContext(token_, QDeadlineTimer(remaining < 0 ? timeoutMs : qMin(remaining, timeoutMs)));
    }
    qint64 remainingTimeMs() const { return deadline_.remainingTime(); }

  private:
    std::shared_ptr<std::atomic_bool> token_;
    QDeadlineTimer deadline_;
};
using TaskResult = Result<QVariant>;
class TaskManager final : public QObject {
    Q_OBJECT
  public:
    using Work = std::function<TaskResult(const TaskContext &)>;
    explicit TaskManager(QObject *parent = nullptr);
    ~TaskManager() override;
    Result<quint64> submit(Work work, int timeoutMs = 10000);
    Status setConcurrency(int limit);
    int pendingCount() const { return int(tokens_.size()); }
    void cancel(quint64 id);
    void shutdown();
  signals:
    void finished(quint64 id, netraxis::TaskResult result);
    void pendingChanged(int count);

  private:
    QThreadPool pool_;
    QHash<quint64, std::shared_ptr<std::atomic_bool>> tokens_;
    quint64 next_ = 1;
    bool accepting_ = true;
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::TaskResult)
