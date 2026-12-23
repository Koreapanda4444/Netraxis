#include "RouterBinding.h"
namespace netraxis {
namespace {
bool hex(const QByteArray &value, bool optional = false) {
    return optional && value.isEmpty() || value.size() == 64 && QByteArray::fromHex(value).toHex() == value;
}
Error invalid() {
    return {ErrorCode::InvalidInput, "Invalid approved router identity binding.", false, "router_identity"};
}
} // namespace
Status RouterIdentityBinding::validate() const {
    if (routerId.isNull() || adapterId.isEmpty() || adapterId.size() > 64 || stableDeviceId.size() > 512 ||
        manufacturer.size() > 256 || model.size() > 256 || !hex(networkSignature) || !hex(profileRevision) ||
        !hex(certificateSha256, true) || !approvedAt.isValid())
        return Status::failure(invalid());
    return success();
}
QJsonObject RouterIdentityBinding::toJson() const {
    return {{"version", 1},
            {"router", routerId.toString(QUuid::WithoutBraces)},
            {"adapter", adapterId},
            {"device_id", stableDeviceId},
            {"manufacturer", manufacturer},
            {"model", model},
            {"network", QString::fromLatin1(networkSignature)},
            {"profile", QString::fromLatin1(profileRevision)},
            {"certificate", QString::fromLatin1(certificateSha256)},
            {"approved_at", approvedAt.toUTC().toString(Qt::ISODateWithMs)}};
}
Result<RouterIdentityBinding> RouterIdentityBinding::fromJson(const QJsonObject &json) {
    for (const auto *key : {"router", "adapter", "device_id", "manufacturer", "model", "network", "profile",
                            "certificate", "approved_at"})
        if (!json.value(key).isString())
            return Result<RouterIdentityBinding>::failure(invalid());
    if (json.value("version").toInt(-1) != 1 || !json.value("approved_at").toString().endsWith('Z'))
        return Result<RouterIdentityBinding>::failure(invalid());
    RouterIdentityBinding value{
        QUuid(json.value("router").toString()),
        json.value("adapter").toString(),
        json.value("device_id").toString(),
        json.value("manufacturer").toString(),
        json.value("model").toString(),
        json.value("network").toString().toLatin1(),
        json.value("profile").toString().toLatin1(),
        json.value("certificate").toString().toLatin1(),
        QDateTime::fromString(json.value("approved_at").toString(), Qt::ISODateWithMs)};
    auto valid = value.validate();
    return valid ? Result<RouterIdentityBinding>::success(value)
                 : Result<RouterIdentityBinding>::failure(valid.error());
}
} // namespace netraxis
