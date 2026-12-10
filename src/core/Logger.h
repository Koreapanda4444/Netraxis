#pragma once
#include "Result.h"
#include <QFile>
#include <QMutex>
#include <optional>
namespace netraxis {
enum class LogLevel { Debug, Info, Warning, Error };
enum class LogEvent { Started, Stopping, SettingsSaved, CollectionFailed, DataDeleted };
class Logger final {
  public:
    Status open();
    Status write(LogLevel level, LogEvent event, std::optional<ErrorCode> code = {});
    void setLevel(LogLevel level) {
        QMutexLocker lock(&mutex_);
        level_ = level;
    }

  private:
    QMutex mutex_;
    QFile file_;
    LogLevel level_ = LogLevel::Info;
};
} // namespace netraxis
