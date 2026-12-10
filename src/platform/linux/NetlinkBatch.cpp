#include <netinet/in.h>
#include "Netlink.h"
#include <linux/netfilter/nfnetlink.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <QSet>
namespace netraxis {
Status Netlink::batch(int protocol, const QVector<NetlinkCommand> &commands, const TaskContext &context) {
    if (commands.isEmpty())
        return success();
    if (commands.size() > 1024)
        return Status::failure(linuxError(EOVERFLOW, "Netlink batch command limit"));
    auto ready = context.check();
    if (!ready)
        return ready;
    int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, protocol);
    if (fd < 0)
        return Status::failure(linuxError(errno, "Open netlink batch socket"));
    struct Socket {
        int fd;
        ~Socket() { ::close(fd); }
    } socket{fd};
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0)
        return Status::failure(linuxError(errno, "Bind netlink batch socket"));
    QByteArray outgoing;
    QSet<quint32> pending;
    quint32 sequence = 1;
    auto append = [&](quint16 type, quint16 flags, const QByteArray &payload, bool ack) {
        nlmsghdr header{};
        header.nlmsg_type = type;
        header.nlmsg_flags = NLM_F_REQUEST | flags | (ack ? NLM_F_ACK : 0);
        header.nlmsg_seq = sequence++;
        header.nlmsg_len = quint32(NLMSG_HDRLEN + payload.size());
        auto message = nativeBytes(header) + payload;
        message.resize(NLMSG_ALIGN(message.size()), '\0');
        outgoing += message;
        if (ack)
            pending.insert(header.nlmsg_seq);
    };
    nfgenmsg boundary{};
    boundary.nfgen_family = AF_UNSPEC;
    boundary.version = NFNETLINK_V0;
    boundary.res_id = htons(NFNL_SUBSYS_NFTABLES);
    append(NFNL_MSG_BATCH_BEGIN, 0, nativeBytes(boundary), false);
    for (const auto &command : commands)
        append(command.type, command.flags, command.payload, true);
    append(NFNL_MSG_BATCH_END, 0, nativeBytes(boundary), false);
    if (outgoing.size() > 128 * 1024)
        return Status::failure(linuxError(EMSGSIZE, "Atomic netlink batch size"));
    ready = context.check();
    if (!ready)
        return ready;
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(fd, outgoing.constData(), size_t(outgoing.size()), 0, reinterpret_cast<sockaddr *>(&kernel),
                 sizeof(kernel)) != outgoing.size())
        return Status::failure(linuxError(errno, "Submit atomic netlink batch"));
    while (!pending.isEmpty()) {
        ready = context.check();
        if (!ready)
            return ready;
        pollfd descriptor{fd, POLLIN, 0};
        auto polled =
            ::poll(&descriptor, 1, int(qBound<qint64>(qint64(1), context.remainingTimeMs(), qint64(100))));
        if (polled < 0) {
            if (errno == EINTR)
                continue;
            return Status::failure(linuxError(errno, "Wait for batch acknowledgement"));
        }
        if (!polled)
            continue;
        QByteArray bytes(65536, Qt::Uninitialized);
        sockaddr_nl sender{};
        iovec vector{bytes.data(), size_t(bytes.size())};
        msghdr message{};
        message.msg_name = &sender;
        message.msg_namelen = sizeof(sender);
        message.msg_iov = &vector;
        message.msg_iovlen = 1;
        auto count = ::recvmsg(fd, &message, 0);
        if (count < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            return Status::failure(linuxError(errno, "Receive batch acknowledgement"));
        }
        if (sender.nl_pid || message.msg_flags & MSG_TRUNC)
            return Status::failure(linuxError(EBADMSG, "Batch acknowledgement sender or size"));
        bytes.resize(qsizetype(count));
        qsizetype offset = 0;
        while (offset + NLMSG_HDRLEN <= bytes.size()) {
            auto header = nativeValue<nlmsghdr>(bytes.mid(offset));
            if (!header || header->nlmsg_len < NLMSG_HDRLEN || header->nlmsg_len > bytes.size() - offset)
                return Status::failure(linuxError(EBADMSG, "Batch acknowledgement length"));
            if (header->nlmsg_type == NLMSG_ERROR) {
                auto error =
                    nativeValue<nlmsgerr>(bytes.mid(offset + NLMSG_HDRLEN, header->nlmsg_len - NLMSG_HDRLEN));
                if (!error)
                    return Status::failure(linuxError(EBADMSG, "Batch acknowledgement"));
                if (error->error)
                    return Status::failure(linuxError(-error->error, "Atomic nftables change"));
                pending.remove(header->nlmsg_seq);
            }
            offset += NLMSG_ALIGN(header->nlmsg_len);
        }
    }
    return success();
}
} // namespace netraxis
