#include "Netlink.h"
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <cerrno>
#include <atomic>
namespace netraxis {
Error linuxError(int code, const QString &operation) {
    return {code == EPERM || code == EACCES                 ? ErrorCode::PermissionDenied
            : code == EOPNOTSUPP || code == EPROTONOSUPPORT ? ErrorCode::Unsupported
            : code == ENODEV || code == ENOENT              ? ErrorCode::Conflict
                                                            : ErrorCode::Network,
            operation + QString(" failed (Linux error %1).").arg(code),
            code == EAGAIN || code == EINTR || code == EBUSY, "linux"};
}
Result<QVector<NetlinkAttribute>> netlinkAttributes(const QByteArray &bytes) {
    QVector<NetlinkAttribute> result;
    qsizetype offset = 0;
    while (offset < bytes.size()) {
        const auto remaining = bytes.size() - offset;
        if (remaining < qsizetype(sizeof(rtattr))) {
            for (qsizetype i = offset; i < bytes.size(); ++i)
                if (bytes[i])
                    return Result<QVector<NetlinkAttribute>>::failure(
                        linuxError(EBADMSG, "Netlink attribute padding"));
            break;
        }
        rtattr header{};
        memcpy(&header, bytes.constData() + offset, sizeof(header));
        if (header.rta_len < sizeof(rtattr) || header.rta_len > remaining)
            return Result<QVector<NetlinkAttribute>>::failure(
                linuxError(EBADMSG, "Netlink attribute length"));
        result.push_back({quint16(header.rta_type & 0x3fff),
                          bytes.mid(offset + sizeof(rtattr), header.rta_len - sizeof(rtattr))});
        offset += RTA_ALIGN(header.rta_len);
    }
    return Result<QVector<NetlinkAttribute>>::success(result);
}
QByteArray netlinkAttribute(quint16 type, const QByteArray &value) {
    rtattr attribute{};
    attribute.rta_type = type;
    attribute.rta_len = quint16(sizeof(rtattr) + value.size());
    auto result = nativeBytes(attribute) + value;
    result.resize(RTA_ALIGN(result.size()), '\0');
    return result;
}
QByteArray netlinkAttributeValue(const QVector<NetlinkAttribute> &values, quint16 type) {
    for (const auto &value : values)
        if (value.type == type)
            return value.value;
    return {};
}
Result<QVector<NetlinkMessage>> Netlink::request(int protocol, quint16 type, quint16 flags,
                                                 const QByteArray &payload, const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<NetlinkMessage>>::failure(ready.error());
    int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, protocol);
    if (fd < 0)
        return Result<QVector<NetlinkMessage>>::failure(linuxError(errno, "Open netlink socket"));
    struct Socket {
        int fd;
        ~Socket() { ::close(fd); }
    } socket{fd};
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0)
        return Result<QVector<NetlinkMessage>>::failure(linuxError(errno, "Bind netlink socket"));
    static std::atomic_uint sequence{1};
    nlmsghdr header{};
    header.nlmsg_len = quint32(NLMSG_HDRLEN + payload.size());
    header.nlmsg_type = type;
    header.nlmsg_flags = flags | NLM_F_REQUEST;
    header.nlmsg_seq = sequence.fetch_add(1);
    QByteArray outgoing = nativeBytes(header) + payload;
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(fd, outgoing.constData(), size_t(outgoing.size()), 0, reinterpret_cast<sockaddr *>(&kernel),
                 sizeof(kernel)) != outgoing.size())
        return Result<QVector<NetlinkMessage>>::failure(linuxError(errno, "Send netlink request"));
    QVector<NetlinkMessage> result;
    qsizetype total = 0;
    while (true) {
        ready = context.check();
        if (!ready)
            return Result<QVector<NetlinkMessage>>::failure(ready.error());
        pollfd descriptor{fd, POLLIN, 0};
        auto polled =
            ::poll(&descriptor, 1, int(qBound<qint64>(qint64(1), context.remainingTimeMs(), qint64(100))));
        if (polled < 0) {
            if (errno == EINTR)
                continue;
            return Result<QVector<NetlinkMessage>>::failure(linuxError(errno, "Wait for netlink response"));
        }
        if (!polled)
            continue;
        if (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL))
            return Result<QVector<NetlinkMessage>>::failure(linuxError(EIO, "Netlink socket state"));
        QByteArray bytes(1024 * 1024, Qt::Uninitialized);
        sockaddr_nl source{};
        iovec vector{bytes.data(), size_t(bytes.size())};
        msghdr message{};
        message.msg_name = &source;
        message.msg_namelen = sizeof(source);
        message.msg_iov = &vector;
        message.msg_iovlen = 1;
        auto count = ::recvmsg(fd, &message, 0);
        if (count < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            return Result<QVector<NetlinkMessage>>::failure(linuxError(errno, "Receive netlink response"));
        }
        if ((message.msg_flags & MSG_TRUNC) || source.nl_pid != 0)
            return Result<QVector<NetlinkMessage>>::failure(
                linuxError(EMSGSIZE, "Truncated or non-kernel netlink response"));
        bytes.resize(qsizetype(count));
        total += bytes.size();
        if (total > 64 * 1024 * 1024)
            return Result<QVector<NetlinkMessage>>::failure(
                linuxError(EOVERFLOW, "Bounded netlink inventory"));
        qsizetype offset = 0;
        while (offset + NLMSG_HDRLEN <= bytes.size()) {
            nlmsghdr response{};
            memcpy(&response, bytes.constData() + offset, sizeof(response));
            if (response.nlmsg_len < NLMSG_HDRLEN || response.nlmsg_len > quint64(bytes.size() - offset))
                return Result<QVector<NetlinkMessage>>::failure(
                    linuxError(EBADMSG, "Netlink message length"));
            auto body = bytes.mid(offset + NLMSG_HDRLEN, response.nlmsg_len - NLMSG_HDRLEN);
            offset += NLMSG_ALIGN(response.nlmsg_len);
            if (response.nlmsg_seq != header.nlmsg_seq)
                continue;
            if (response.nlmsg_flags & NLM_F_DUMP_INTR)
                return Result<QVector<NetlinkMessage>>::failure(
                    {ErrorCode::Conflict, "The kernel inventory changed during collection. Refresh it again.",
                     true, "linux"});
            if (response.nlmsg_type == NLMSG_ERROR) {
                auto error = nativeValue<nlmsgerr>(body);
                if (!error)
                    return Result<QVector<NetlinkMessage>>::failure(
                        linuxError(EBADMSG, "Netlink acknowledgement"));
                if (error->error)
                    return Result<QVector<NetlinkMessage>>::failure(
                        linuxError(-error->error, "Netlink operation"));
                if (!(flags & NLM_F_DUMP))
                    return Result<QVector<NetlinkMessage>>::success(result);
                continue;
            }
            if (response.nlmsg_type == NLMSG_DONE) {
                auto error = nativeValue<int>(body);
                if (error && *error < 0)
                    return Result<QVector<NetlinkMessage>>::failure(linuxError(-*error, "Netlink dump"));
                return Result<QVector<NetlinkMessage>>::success(result);
            }
            if (response.nlmsg_type == NLMSG_OVERRUN)
                return Result<QVector<NetlinkMessage>>::failure(linuxError(ENOBUFS, "Netlink overrun"));
            result.push_back({response.nlmsg_type, response.nlmsg_flags, body});
            if (result.size() > 100000)
                return Result<QVector<NetlinkMessage>>::failure(
                    linuxError(EOVERFLOW, "Netlink record limit"));
            if (!(response.nlmsg_flags & NLM_F_MULTI) && !(flags & NLM_F_ACK))
                return Result<QVector<NetlinkMessage>>::success(result);
        }
    }
}
} // namespace netraxis
