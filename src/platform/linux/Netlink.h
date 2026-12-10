#pragma once
#include "platform/base/NetworkPlatform.h"
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <cstring>
namespace netraxis {
struct NetlinkMessage {
    quint16 type = 0, flags = 0;
    QByteArray payload;
};
struct NetlinkAttribute {
    quint16 type = 0;
    QByteArray value;
};
Error linuxError(int code, const QString &operation);
Result<QVector<NetlinkAttribute>> netlinkAttributes(const QByteArray &bytes);
QByteArray netlinkAttribute(quint16 type, const QByteArray &value);
QByteArray netlinkAttributeValue(const QVector<NetlinkAttribute> &values, quint16 type);
template <class T> QByteArray nativeBytes(const T &value) {
    return QByteArray(reinterpret_cast<const char *>(&value), sizeof(T));
}
template <class T> std::optional<T> nativeValue(const QByteArray &bytes) {
    if (bytes.size() < qsizetype(sizeof(T)))
        return {};
    T value{};
    memcpy(&value, bytes.constData(), sizeof(T));
    return value;
}
struct NetlinkCommand {
    quint16 type = 0, flags = 0;
    QByteArray payload;
};
class Netlink final {
  public:
    static Status batch(int protocol, const QVector<NetlinkCommand> &commands, const TaskContext &context);
    static Result<QVector<NetlinkMessage>> request(int protocol, quint16 type, quint16 flags,
                                                   const QByteArray &payload, const TaskContext &context);
};
} // namespace netraxis
