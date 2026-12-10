#pragma once
#include "Logger.h"
#include <QByteArray>
namespace netraxis {
struct RuntimeSettings {
    int workerLimit = 4, timeoutMs = 10000, retentionDays = 30, storageMiB = 128;
    LogLevel logLevel = LogLevel::Info;
    QByteArray geometry;
    Status validate() const;
};
class SettingsStore final {
  public:
    Result<RuntimeSettings> load() const;
    Status save(const RuntimeSettings &settings) const;
};
} // namespace netraxis
