#pragma once
#include "RouterCapabilities.h"
#include <QJsonValue>
namespace netraxis {
enum class RouterFieldType {
    Boolean,
    Integer,
    Text,
    IpAddress,
    Subnet,
    Port,
    Choice,
    Endpoint,
    HardwareAddress
};
struct RouterSettingField {
    QString id, label, description;
    RouterFieldType type = RouterFieldType::Text;
    bool required = false, readOnly = false;
    qint64 minimum = 0, maximum = 2147483647;
    int minimumLength = 0, maximumLength = 256;
    QStringList choices;
    std::optional<QJsonValue> defaultValue;
    Status validate() const;
};
struct RouterSettingSchema {
    QString id, adapterId, revision, title, description;
    RouterCapabilityKind capability = RouterCapabilityKind::Connectivity;
    QVector<RouterSettingField> fields;
    Status validate() const;
};
Result<QJsonObject> validateRouterSettings(const RouterSettingSchema &schema, const QJsonObject &values);
} // namespace netraxis

Q_DECLARE_METATYPE(netraxis::RouterSettingSchema)
