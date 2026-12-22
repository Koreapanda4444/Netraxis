#include "RouterSettings.h"
#include "ManagementEndpoint.h"
#include "domain/LanModels.h"
#include <QRegularExpression>
#include <QSet>
#include <cmath>
namespace netraxis {
namespace {
Error invalid(const QString &reason) { return {ErrorCode::InvalidInput, reason, false, "router_schema"}; }
Result<QJsonValue> fieldValue(const RouterSettingField &field, const QJsonValue &value) {
    auto failure = [&](const QString &message) {
        return Result<QJsonValue>::failure(invalid(field.label + ": " + message));
    };
    if (field.type == RouterFieldType::Boolean)
        return value.isBool() ? Result<QJsonValue>::success(value) : failure("a boolean is required.");
    if (field.type == RouterFieldType::Integer || field.type == RouterFieldType::Port) {
        if (!value.isDouble() || !std::isfinite(value.toDouble()) ||
            std::floor(value.toDouble()) != value.toDouble() || value.toDouble() < field.minimum ||
            value.toDouble() > field.maximum ||
            (field.type == RouterFieldType::Port && (value.toDouble() < 1 || value.toDouble() > 65535)))
            return failure("an integer inside the allowed range is required.");
        return Result<QJsonValue>::success(value);
    }
    if (!value.isString())
        return failure("a text value is required.");
    auto text = value.toString();
    if (text.size() < field.minimumLength || text.size() > field.maximumLength || text.contains(QChar::Null))
        return failure("the text length is outside the allowed range.");
    if (field.type == RouterFieldType::IpAddress) {
        auto address = IpAddress::parse(text);
        if (!address)
            return failure("a numeric IPv4 or IPv6 address is required.");
        return Result<QJsonValue>::success(address.value().text());
    }
    if (field.type == RouterFieldType::Subnet) {
        auto subnet = IpSubnet::parse(text);
        if (!subnet)
            return failure("an IP prefix is required.");
        return Result<QJsonValue>::success(subnet.value().text());
    }
    if (field.type == RouterFieldType::Choice && !field.choices.contains(text))
        return failure("choose a value supplied by this schema.");
    if (field.type == RouterFieldType::Endpoint && !validManagementEndpoint(QUrl(text), false))
        return failure("an HTTPS endpoint without credentials, query or fragment is required.");
    if (field.type == RouterFieldType::HardwareAddress) {
        static const QRegularExpression pattern("^(?:[a-fA-F0-9]{12}|(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2})$");
        auto canonical = text;
        canonical.remove(':');
        auto hardware = QByteArray::fromHex(canonical.toLatin1());
        if (!pattern.match(text).hasMatch() || !usableHardwareAddress(hardware))
            return failure("a unicast six-byte hardware address is required.");
        return Result<QJsonValue>::success(QString::fromLatin1(hardware.toHex(':')));
    }
    return Result<QJsonValue>::success(value);
}
} // namespace
Status RouterSettingField::validate() const {
    static const QRegularExpression name("^[a-z][a-z0-9_]{0,63}$");
    if (!name.match(id).hasMatch() || label.trimmed().isEmpty() || label.size() > 160 ||
        description.size() > 1024 || int(type) < 0 || int(type) > int(RouterFieldType::HardwareAddress) ||
        minimum > maximum || minimum < -9007199254740991LL || maximum > 9007199254740991LL ||
        minimumLength < 0 || maximumLength < minimumLength || maximumLength > 4096 || choices.size() > 256 ||
        (type == RouterFieldType::Choice && choices.isEmpty()))
        return Status::failure(invalid("Invalid router setting field."));
    QSet<QString> unique;
    for (const auto &choice : choices) {
        if (choice.size() > maximumLength || choice.size() < minimumLength || unique.contains(choice))
            return Status::failure(invalid("Invalid or duplicate router setting choice."));
        unique.insert(choice);
    }
    if (defaultValue) {
        auto value = fieldValue(*this, *defaultValue);
        if (!value)
            return Status::failure(value.error());
    }
    return success();
}
Status RouterSettingSchema::validate() const {
    static const QRegularExpression name("^[a-z][a-z0-9._-]{0,127}$");
    if (!name.match(id).hasMatch() || !name.match(adapterId).hasMatch() || adapterId.size() > 64 ||
        revision.isEmpty() || revision.size() > 128 || title.trimmed().isEmpty() || title.size() > 160 ||
        description.size() > 2048 || fields.isEmpty() || fields.size() > 64 || int(capability) < 0 ||
        int(capability) > int(RouterCapabilityKind::Backup))
        return Status::failure(invalid("Invalid router settings schema."));
    QSet<QString> keys;
    for (const auto &field : fields) {
        auto valid = field.validate();
        if (!valid)
            return valid;
        if (keys.contains(field.id))
            return Status::failure(invalid("Duplicate router setting field."));
        keys.insert(field.id);
    }
    return success();
}
Result<QJsonObject> validateRouterSettings(const RouterSettingSchema &schema, const QJsonObject &values) {
    auto valid = schema.validate();
    if (!valid)
        return Result<QJsonObject>::failure(valid.error());
    if (values.size() > schema.fields.size())
        return Result<QJsonObject>::failure(invalid("Unexpected router setting fields."));
    QSet<QString> allowed;
    for (const auto &field : schema.fields)
        allowed.insert(field.id);
    for (auto it = values.begin(); it != values.end(); ++it)
        if (!allowed.contains(it.key()))
            return Result<QJsonObject>::failure(
                invalid("The draft contains a field outside this adapter schema."));
    QJsonObject normalized;
    for (const auto &field : schema.fields) {
        if (!values.contains(field.id)) {
            if (field.required && !field.readOnly)
                return Result<QJsonObject>::failure(invalid(field.label + ": this field is required."));
            continue;
        }
        if (field.readOnly)
            return Result<QJsonObject>::failure(invalid(field.label + ": this field is read only."));
        auto value = fieldValue(field, values.value(field.id));
        if (!value)
            return Result<QJsonObject>::failure(value.error());
        normalized.insert(field.id, value.value());
    }
    return Result<QJsonObject>::success(normalized);
}
} // namespace netraxis
