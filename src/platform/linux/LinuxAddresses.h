#pragma once
#include "Netlink.h"
#include "platform/base/NativeNormalization.h"
namespace netraxis {
struct LinuxAddress {
    int index = 0;
    NativeAddressRecord value;
    quint32 flags = 0;
    quint8 scope = 0;
    QByteArray nativeMessage;
};
Result<IpAddress> linuxIp(int family, const QByteArray &bytes, int index = 0);
QByteArray linuxAddressBytes(const IpAddress &address);
Result<QVector<LinuxAddress>> linuxAddresses(const TaskContext &context);
} // namespace netraxis
