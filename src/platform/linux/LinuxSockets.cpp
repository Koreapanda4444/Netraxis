#include "LinuxPlatform.h"
#include "Netlink.h"
#include "platform/base/NativeSupport.h"
#include <QFile>
#include <QSet>
#include <QFileInfo>
#include <QDir>
#include <QRegularExpression>
#include <arpa/inet.h>
#include <unistd.h>
namespace netraxis {
namespace {
struct ProcSocket {
    SocketObservation value;
    quint64 inode;
};
Result<QPair<IpAddress, quint16>> endpoint(const QString &text, bool ipv6) {
    auto parts = text.split(':');
    if (parts.size() != 2 || parts[0].size() != (ipv6 ? 32 : 8))
        return Result<QPair<IpAddress, quint16>>::failure(linuxError(EBADMSG, "Socket address fields"));
    bool ok = false;
    auto port = parts[1].toUInt(&ok, 16);
    if (!ok || port > 65535)
        return Result<QPair<IpAddress, quint16>>::failure(linuxError(EBADMSG, "Socket port"));
    QHostAddress address;
    if (ipv6) {
        Q_IPV6ADDR bytes;
        for (int i = 0; i < 4; ++i) {
            auto word = parts[0].mid(i * 8, 8).toUInt(&ok, 16);
            if (!ok)
                return Result<QPair<IpAddress, quint16>>::failure(linuxError(EBADMSG, "Socket IPv6 word"));
            memcpy(bytes.c + i * 4, &word, 4);
        }
        address = QHostAddress(bytes);
    } else {
        auto word = parts[0].toUInt(&ok, 16);
        if (!ok)
            return Result<QPair<IpAddress, quint16>>::failure(linuxError(EBADMSG, "Socket IPv4 word"));
        address = QHostAddress(ntohl(word));
    }
    auto parsed = IpAddress::parse(address.toString());
    if (!parsed)
        return Result<QPair<IpAddress, quint16>>::failure(parsed.error());
    return Result<QPair<IpAddress, quint16>>::success({parsed.value(), quint16(port)});
}
QString state(const QString &text, bool tcp) {
    if (!tcp)
        return text == "07" ? "BOUND" : text == "01" ? "CONNECTED" : "UDP_" + text;
    static const QHash<QString, QString> states{
        {"01", "ESTABLISHED"}, {"02", "SYN_SENT"},  {"03", "SYN_RECEIVED"}, {"04", "FIN_WAIT_1"},
        {"05", "FIN_WAIT_2"},  {"06", "TIME_WAIT"}, {"07", "CLOSED"},       {"08", "CLOSE_WAIT"},
        {"09", "LAST_ACK"},    {"0A", "LISTEN"},    {"0B", "CLOSING"}};
    return states.value(text, "UNKNOWN_" + text);
}
} // namespace
Result<QVector<Observation<SocketObservation>>> LinuxPlatform::sockets(const TaskContext &context) {
    QVector<ProcSocket> sockets;
    bool opened = false, partial = false;
    for (const auto &name : {QString("tcp"), QString("tcp6"), QString("udp"), QString("udp6")}) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
        QFile file("/proc/net/" + name);
        if (!file.open(QIODevice::ReadOnly)) {
            if (file.exists())
                partial = true;
            continue;
        }
        opened = true;
        auto bytes = file.read(16 * 1024 * 1024 + 1);
        if (bytes.size() > 16 * 1024 * 1024)
            return Result<QVector<Observation<SocketObservation>>>::failure(
                linuxError(EOVERFLOW, "Socket inventory file"));
        auto lines = QString::fromLatin1(bytes).split('\n');
        for (int i = 1; i < lines.size(); ++i) {
            auto fields = lines[i].split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
            if (fields.isEmpty())
                continue;
            if (fields.size() < 10) {
                partial = true;
                continue;
            }
            auto local = endpoint(fields[1], name.endsWith('6')),
                 remote = endpoint(fields[2], name.endsWith('6'));
            bool ok = false;
            auto inode = fields[9].toULongLong(&ok);
            if (!local || !remote || !ok) {
                partial = true;
                continue;
            }
            SocketObservation value;
            value.transport = name.startsWith("tcp") ? Transport::Tcp : Transport::Udp;
            value.localAddress = local.value().first;
            value.localPort = local.value().second;
            if (remote.value().second) {
                value.remoteAddress = remote.value().first;
                value.remotePort = remote.value().second;
            }
            value.state = state(fields[3].toUpper(), value.transport == Transport::Tcp);
            sockets.push_back({value, inode});
            if (sockets.size() > 100000)
                return Result<QVector<Observation<SocketObservation>>>::failure(
                    linuxError(EOVERFLOW, "Socket record limit"));
        }
    }
    if (!opened)
        return Result<QVector<Observation<SocketObservation>>>::failure(
            linuxError(EACCES, "Process socket inventories"));
    QSet<quint64> wanted;
    for (const auto &socket : sockets)
        if (socket.inode)
            wanted.insert(socket.inode);
    struct Process {
        quint64 pid;
        QString path;
    };
    QHash<quint64, QVector<Process>> owners;
    int descriptors = 0;
    for (const auto &pid : QDir("/proc").entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool numeric = false;
        auto processId = pid.toULongLong(&numeric);
        if (!numeric)
            continue;
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
        QDir directory("/proc/" + pid + "/fd");
        if (!directory.isReadable()) {
            partial = true;
            continue;
        }
        auto paths = directory.entryList(QDir::AllEntries | QDir::NoDotAndDotDot);
        for (const auto &fd : paths) {
            if (++descriptors > 1000000)
                return Result<QVector<Observation<SocketObservation>>>::failure(
                    linuxError(EOVERFLOW, "Process descriptor scan limit"));
            QByteArray target(256, Qt::Uninitialized);
            auto source = QFile::encodeName(directory.filePath(fd));
            auto count = ::readlink(source.constData(), target.data(), size_t(target.size()));
            if (count < 0)
                continue;
            target.resize(qsizetype(count));
            if (!target.startsWith("socket:[") || !target.endsWith(']'))
                continue;
            bool ok = false;
            auto inode = target.mid(8, target.size() - 9).toULongLong(&ok);
            if (!ok || !wanted.contains(inode))
                continue;
            auto &list = owners[inode];
            bool duplicate = false;
            for (const auto &existing : list)
                if (existing.pid == processId)
                    duplicate = true;
            if (!duplicate && list.size() < 32)
                list.push_back({processId, QFileInfo("/proc/" + pid + "/exe").symLinkTarget()});
        }
    }
    QVector<Observation<SocketObservation>> result;
    for (const auto &socket : sockets) {
        const auto processes = owners.value(socket.inode);
        if (processes.isEmpty()) {
            auto observation =
                nativeObservation(socket.value, descriptor(), "socket/" + QString::number(socket.inode),
                                  "Linux./proc/net+proc/fd", ErrorCode::PermissionDenied);
            result.push_back(observation);
        } else
            for (const auto &owner : processes) {
                auto value = socket.value;
                value.processId = owner.pid;
                value.executable = owner.path;
                value.processVisible = !owner.path.isEmpty();
                result.push_back(nativeObservation(
                    value, descriptor(),
                    "socket/" + QString::number(socket.inode) + "/" + QString::number(owner.pid),
                    "Linux./proc/net+proc/fd",
                    partial || !value.processVisible ? std::optional<ErrorCode>(ErrorCode::PermissionDenied)
                                                     : std::nullopt));
            }
    }
    return Result<QVector<Observation<SocketObservation>>>::success(result);
}
} // namespace netraxis
