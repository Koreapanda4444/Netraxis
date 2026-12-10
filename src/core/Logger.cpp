#include "Logger.h"
#include "Paths.h"
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
namespace netraxis {
namespace {
Status error() {
    return Status::failure({ErrorCode::Storage, "Cannot write the application event log.", true, "logger"});
}
} // namespace
Status Logger::open() {
    QMutexLocker lock(&mutex_);
    auto path = dataDirectory();
    if (!path)
        return Status::failure(path.error());
    file_.setFileName(path.value() + "/events.log");
    if (!file_.open(QIODevice::WriteOnly | QIODevice::Append))
        return error();
    if (!file_.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
        file_.close();
        return error();
    }
    return success();
}
Status Logger::write(LogLevel level, LogEvent event, std::optional<ErrorCode> code) {
    QMutexLocker lock(&mutex_);
    if (level < level_)
        return success();
    if (!file_.isOpen())
        return error();
    if (file_.size() > 512 * 1024) {
        const auto name = file_.fileName();
        file_.close();
        if (QFile::exists(name + ".1") && !QFile::remove(name + ".1"))
            return error();
        if (!QFile::rename(name, name + ".1") || !file_.open(QIODevice::WriteOnly | QIODevice::Append))
            return error();
        file_.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    }
    QJsonObject object{{"at", QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                       {"level", int(level)},
                       {"event", int(event)}};
    if (code)
        object.insert("error_code", int(*code));
    const auto bytes = QJsonDocument(object).toJson(QJsonDocument::Compact) + '\n';
    return file_.write(bytes) == bytes.size() && file_.flush() ? success() : error();
}
} // namespace netraxis
