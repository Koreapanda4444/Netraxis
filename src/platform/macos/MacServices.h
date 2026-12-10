#pragma once
#include "MacNative.h"
namespace netraxis {
struct MacService {
    QString id, nativeInterfaceId, bsdName, name;
    bool enabled = false;
    QJsonObject ipv4, ipv6;
};
Result<QVector<MacService>> macServices(const TaskContext &context);
Result<QByteArray> macSysctl(QVector<int> mib, const TaskContext &context);
} // namespace netraxis
