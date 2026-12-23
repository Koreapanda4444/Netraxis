#include "RouterPreferences.h"
#include "Identity.h"
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput, "Invalid router preferences.", false, "router_preferences"};
}
} // namespace
Status RouterPreferences::validate() const {
    if (routerId.isNull() || (!alias.isEmpty() && !validName(alias)) || principal.size() > 256 ||
        principal.contains(QChar::Null) || principal.contains('\n') || principal.contains('\r') ||
        (autoReauthenticate && !autoReconnect))
        return Status::failure(invalid());
    return success();
}
QJsonObject RouterPreferences::toJson() const {
    return {{"version", 1},
            {"router", routerId.toString(QUuid::WithoutBraces)},
            {"alias", alias},
            {"principal", principal},
            {"enabled", enabled},
            {"auto_reconnect", autoReconnect},
            {"auto_reauthenticate", autoReauthenticate},
            {"allow_http_credentials", allowHttpCredentials},
            {"last_synchronized_at", lastSynchronizedAt.isValid()
                                         ? lastSynchronizedAt.toUTC().toString(Qt::ISODateWithMs)
                                         : QString()}};
}
Result<RouterPreferences> RouterPreferences::fromJson(const QJsonObject &json) {
    if (json.value("version").toInt(-1) != 1 || !json.value("router").isString() ||
        !json.value("alias").isString() || !json.value("principal").isString())
        return Result<RouterPreferences>::failure(invalid());
    for (const auto *key : {"enabled", "auto_reconnect", "auto_reauthenticate", "allow_http_credentials"})
        if (!json.value(key).isBool())
            return Result<RouterPreferences>::failure(invalid());
    RouterPreferences value{QUuid(json.value("router").toString()),
                            json.value("alias").toString(),
                            json.value("principal").toString(),
                            json.value("enabled").toBool(),
                            json.value("auto_reconnect").toBool(),
                            json.value("auto_reauthenticate").toBool(),
                            json.value("allow_http_credentials").toBool(),
                            {}};
    if (json.contains("last_synchronized_at")) {
        const auto stored = json.value("last_synchronized_at");
        if (!stored.isString())
            return Result<RouterPreferences>::failure(invalid());
        const auto stamp = stored.toString();
        if (!stamp.isEmpty()) {
            value.lastSynchronizedAt = QDateTime::fromString(stamp, Qt::ISODateWithMs);
            if (!stamp.endsWith('Z') || !value.lastSynchronizedAt.isValid())
                return Result<RouterPreferences>::failure(invalid());
        }
    }
    auto valid = value.validate();
    return valid ? Result<RouterPreferences>::success(value)
                 : Result<RouterPreferences>::failure(valid.error());
}
} // namespace netraxis
