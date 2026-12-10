#include "Settings.h"
#include "Paths.h"
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <cmath>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData,
            "Settings are invalid or unsupported. Save valid settings before enabling automatic cleanup.",
            false, "settings"};
}
} // namespace
Status RuntimeSettings::validate() const {
    if (workerLimit < 1 || workerLimit > 16 || timeoutMs < 500 || timeoutMs > 120000 || retentionDays < 1 ||
        retentionDays > 3650 || storageMiB < 16 || storageMiB > 4096 || int(logLevel) < 0 ||
        int(logLevel) > 3 || geometry.size() > 16384)
        return Status::failure(invalid());
    return success();
}
Result<RuntimeSettings> SettingsStore::load() const {
    auto directory = dataDirectory();
    if (!directory)
        return Result<RuntimeSettings>::failure(directory.error());
    QFile file(directory.value() + "/settings.json");
    if (!file.exists())
        return Result<RuntimeSettings>::success({});
    if (!file.open(QIODevice::ReadOnly) || file.size() > 65536)
        return Result<RuntimeSettings>::failure(invalid());
    const auto doc = QJsonDocument::fromJson(file.readAll());
    if (!doc.isObject())
        return Result<RuntimeSettings>::failure(invalid());
    auto o = doc.object();
    for (auto key : {"version", "workers", "timeout_ms", "retention_days", "storage_mib", "log_level"}) {
        auto v = o.value(key);
        if (!v.isDouble() || !std::isfinite(v.toDouble()) || v.toDouble() != v.toInt(-1))
            return Result<RuntimeSettings>::failure(invalid());
    }
    if (o.value("version").toInt() != 1 || !o.value("geometry").isString())
        return Result<RuntimeSettings>::failure(invalid());
    auto geometry = QByteArray::fromBase64Encoding(o.value("geometry").toString().toLatin1(),
                                                   QByteArray::AbortOnBase64DecodingErrors);
    if (!geometry)
        return Result<RuntimeSettings>::failure(invalid());
    RuntimeSettings value{o.value("workers").toInt(),
                          o.value("timeout_ms").toInt(),
                          o.value("retention_days").toInt(),
                          o.value("storage_mib").toInt(),
                          static_cast<LogLevel>(o.value("log_level").toInt()),
                          geometry.decoded};
    auto valid = value.validate();
    return valid ? Result<RuntimeSettings>::success(value) : Result<RuntimeSettings>::failure(valid.error());
}
Status SettingsStore::save(const RuntimeSettings &value) const {
    auto valid = value.validate();
    if (!valid)
        return valid;
    auto directory = dataDirectory();
    if (!directory)
        return Status::failure(directory.error());
    QSaveFile file(directory.value() + "/settings.json");
    if (!file.open(QIODevice::WriteOnly))
        return Status::failure({ErrorCode::Storage, "Cannot save settings.", true, "settings"});
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    auto bytes = QJsonDocument(QJsonObject{{"version", 1},
                                           {"workers", value.workerLimit},
                                           {"timeout_ms", value.timeoutMs},
                                           {"retention_days", value.retentionDays},
                                           {"storage_mib", value.storageMiB},
                                           {"log_level", int(value.logLevel)},
                                           {"geometry", QString::fromLatin1(value.geometry.toBase64())}})
                     .toJson();
    if (file.write(bytes) != bytes.size() || !file.commit())
        return Status::failure({ErrorCode::Storage, "Cannot commit settings.", true, "settings"});
    return success();
}
} // namespace netraxis
