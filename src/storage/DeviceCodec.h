#pragma once
#include "domain/DeviceModels.h"
#include <QJsonArray>
#include <QJsonObject>
namespace netraxis {
inline QJsonObject encodeDevice(const LanDevice &value) {
    QJsonArray addresses;
    for (const auto &address : value.addresses)
        addresses.append(address.text());
    return {{"id", value.id.toString(QUuid::WithoutBraces)},
            {"workspace", value.workspaceId.toString(QUuid::WithoutBraces)},
            {"name", value.name},
            {"hardware", QString::fromLatin1(value.hardwareAddress.toHex())},
            {"addresses", addresses}};
}
inline Result<LanDevice> decodeDevice(const QJsonObject &object) {
    auto invalid = []() {
        return Result<LanDevice>::failure(
            {ErrorCode::CorruptData, "A stored device profile is invalid.", false, "device_repository"});
    };
    LanDevice value{QUuid(object.value("id").toString()),
                    QUuid(object.value("workspace").toString()),
                    object.value("name").toString(),
                    {},
                    {}};
    auto hex = object.value("hardware").toString().toLatin1();
    value.hardwareAddress = QByteArray::fromHex(hex);
    if (value.hardwareAddress.toHex() != hex.toLower() || !object.value("addresses").isArray())
        return invalid();
    for (const auto &entry : object.value("addresses").toArray()) {
        auto ip = IpAddress::parse(entry.toString());
        if (!ip)
            return invalid();
        value.addresses.push_back(ip.value());
    }
    return value.validate() ? Result<LanDevice>::success(value) : invalid();
}
} // namespace netraxis
