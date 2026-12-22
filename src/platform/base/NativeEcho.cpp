#include <QtGlobal>
#ifdef Q_OS_WIN
#include "platform/windows/WindowsNative.h"
#include <icmpapi.h>
#include <iphlpapi.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>
#include <cerrno>
#include <cstring>
#endif
#include "NativeEcho.h"
#include <QElapsedTimer>
#include <QRandomGenerator>
namespace netraxis {
namespace {
#ifndef Q_OS_WIN
Error echoError(const QString &action, int code) {
    return {code == EACCES || code == EPERM                 ? ErrorCode::PermissionDenied
            : code == EPROTONOSUPPORT || code == EOPNOTSUPP ? ErrorCode::Unsupported
                                                            : ErrorCode::Network,
            action + QString(" failed (system error %1).").arg(code), false, "native_echo"};
}
quint16 echoChecksum(const QByteArray &bytes) {
    quint32 sum = 0;
    for (int i = 0; i < bytes.size(); i += 2)
        sum += (quint32(quint8(bytes[i])) << 8) + (i + 1 < bytes.size() ? quint8(bytes[i + 1]) : 0);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return quint16(~sum);
}
#endif
} // namespace
Result<EchoSample> nativeEcho(const IpAddress &source, const IpAddress &destination, quint32 interfaceIndex,
                              int timeoutMs, const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<EchoSample>::failure(ready.error());
    if (source.isV4() != destination.isV4() || !interfaceIndex || timeoutMs < 100 || timeoutMs > 2000)
        return Result<EchoSample>::failure(
            {ErrorCode::InvalidInput,
             "A bounded echo request requires matching source/destination families and an interface.", false,
             "native_echo"});
    if (context.remainingTimeMs() >= 0)
        timeoutMs = int(qMin<qint64>(timeoutMs, context.remainingTimeMs()));
    if (timeoutMs < 1)
        return Result<EchoSample>::failure(
            {ErrorCode::Timeout, "The echo deadline expired.", true, "native_echo"});
#ifdef Q_OS_WIN
    HANDLE handle = source.isV4() ? IcmpCreateFile() : Icmp6CreateFile();
    if (handle == INVALID_HANDLE_VALUE)
        return Result<EchoSample>::failure(windowsError(GetLastError(), "Open ICMP echo handle"));
    struct Handle {
        HANDLE value;
        ~Handle() { IcmpCloseHandle(value); }
    } guard{handle};
    char payload[16] = "Netraxis echo";
    QByteArray reply(2048, '\0');
    DWORD count = 0;
    if (source.isV4())
        count = IcmpSendEcho2Ex(handle, nullptr, nullptr, nullptr, htonl(source.native().toIPv4Address()),
                                htonl(destination.native().toIPv4Address()), payload, sizeof(payload),
                                nullptr, reply.data(), DWORD(reply.size()), DWORD(timeoutMs));
    else {
        sockaddr_in6 from{}, to{};
        from.sin6_family = AF_INET6;
        to.sin6_family = AF_INET6;
        auto a = source.native().toIPv6Address(), b = destination.native().toIPv6Address();
        memcpy(&from.sin6_addr, a.c, 16);
        memcpy(&to.sin6_addr, b.c, 16);
        from.sin6_scope_id = interfaceIndex;
        if (destination.native().isLinkLocal())
            to.sin6_scope_id = interfaceIndex;
        count = Icmp6SendEcho2(handle, nullptr, nullptr, nullptr, &from, &to, payload, sizeof(payload),
                               nullptr, reply.data(), DWORD(reply.size()), DWORD(timeoutMs));
    }
    EchoSample sample;
    sample.measuredAt = QDateTime::currentDateTimeUtc();
    sample.source = "Windows.ICMP";
    if (!count) {
        auto code = GetLastError();
        if (code == IP_REQ_TIMED_OUT) {
            sample.detail = "No echo reply; filtering or non-response does not establish offline state.";
            return Result<EchoSample>::success(sample);
        }
        return Result<EchoSample>::failure(windowsError(code, "Send bounded ICMP echo"));
    }
    ULONG status = 0, rtt = 0;
    if (source.isV4()) {
        auto *value = reinterpret_cast<const ICMP_ECHO_REPLY *>(reply.constData());
        status = value->Status;
        rtt = value->RoundTripTime;
    } else {
        auto *value = reinterpret_cast<const ICMPV6_ECHO_REPLY *>(reply.constData());
        status = value->Status;
        rtt = value->RoundTripTime;
    }
    sample.outcome = status == IP_SUCCESS         ? EchoOutcome::Responded
                     : status == IP_REQ_TIMED_OUT ? EchoOutcome::NoReply
                                                  : EchoOutcome::Unreachable;
    if (sample.outcome == EchoOutcome::Responded)
        sample.roundTripMs = rtt;
    sample.detail = sample.outcome == EchoOutcome::Responded
                        ? "The selected address replied to one ICMP echo."
                        : "An ICMP error was returned; this does not establish offline state.";
    ready = context.check();
    return ready ? Result<EchoSample>::success(sample) : Result<EchoSample>::failure(ready.error());
#else
    const bool v4 = source.isV4();
    int fd = ::socket(v4 ? AF_INET : AF_INET6, SOCK_DGRAM, v4 ? int(IPPROTO_ICMP) : int(IPPROTO_ICMPV6));
    if (fd < 0)
        return Result<EchoSample>::failure(echoError("Open datagram ICMP socket", errno));
    struct Socket {
        int value;
        ~Socket() { ::close(value); }
    } socket{fd};
    sockaddr_storage from{}, to{};
    socklen_t length = 0;
    if (v4) {
        auto *a = reinterpret_cast<sockaddr_in *>(&from), *b = reinterpret_cast<sockaddr_in *>(&to);
        a->sin_family = b->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(source.native().toIPv4Address());
        b->sin_addr.s_addr = htonl(destination.native().toIPv4Address());
        length = sizeof(sockaddr_in);
#ifdef Q_OS_MACOS
        a->sin_len = b->sin_len = sizeof(sockaddr_in);
#endif
    } else {
        auto *a = reinterpret_cast<sockaddr_in6 *>(&from), *b = reinterpret_cast<sockaddr_in6 *>(&to);
        a->sin6_family = b->sin6_family = AF_INET6;
        auto sourceBytes = source.native().toIPv6Address(),
             targetBytes = destination.native().toIPv6Address();
        memcpy(&a->sin6_addr, sourceBytes.c, 16);
        memcpy(&b->sin6_addr, targetBytes.c, 16);
        if (source.native().isLinkLocal())
            a->sin6_scope_id = interfaceIndex;
        if (destination.native().isLinkLocal())
            b->sin6_scope_id = interfaceIndex;
        length = sizeof(sockaddr_in6);
#ifdef Q_OS_MACOS
        a->sin6_len = b->sin6_len = sizeof(sockaddr_in6);
#endif
    }
    if (::bind(fd, reinterpret_cast<sockaddr *>(&from), length) < 0)
        return Result<EchoSample>::failure(echoError("Bind ICMP source address", errno));
#ifdef Q_OS_MACOS
    unsigned index = interfaceIndex;
    if (::setsockopt(fd, v4 ? IPPROTO_IP : IPPROTO_IPV6, v4 ? IP_BOUND_IF : IPV6_BOUND_IF, &index,
                     sizeof(index)) < 0)
        return Result<EchoSample>::failure(echoError("Bind ICMP interface", errno));
#endif
    QByteArray packet(8, '\0');
    packet[0] = char(v4 ? 8 : 128);
    packet[6] = 0;
    packet[7] = 1;
    QByteArray marker("Netraxis", 8);
    for (int i = 0; i < 2; ++i) {
        auto random = QRandomGenerator::global()->generate64();
        marker.append(reinterpret_cast<const char *>(&random), sizeof(random));
    }
    packet += marker;
    if (v4) {
        auto checksum = echoChecksum(packet);
        packet[2] = char(checksum >> 8);
        packet[3] = char(checksum & 0xff);
    }
    iovec vector{packet.data(), size_t(packet.size())};
    msghdr message{};
    message.msg_name = &to;
    message.msg_namelen = length;
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
#ifdef Q_OS_LINUX
    union Control {
        cmsghdr alignment;
        char bytes[CMSG_SPACE(sizeof(in6_pktinfo))];
    } control{};
    message.msg_control = control.bytes;
    message.msg_controllen = v4 ? CMSG_SPACE(sizeof(in_pktinfo)) : CMSG_SPACE(sizeof(in6_pktinfo));
    auto *header = CMSG_FIRSTHDR(&message);
    header->cmsg_level = v4 ? IPPROTO_IP : IPPROTO_IPV6;
    header->cmsg_type = v4 ? IP_PKTINFO : IPV6_PKTINFO;
    header->cmsg_len = v4 ? CMSG_LEN(sizeof(in_pktinfo)) : CMSG_LEN(sizeof(in6_pktinfo));
    if (v4) {
        in_pktinfo info{};
        info.ipi_ifindex = int(interfaceIndex);
        info.ipi_spec_dst = reinterpret_cast<sockaddr_in *>(&from)->sin_addr;
        memcpy(CMSG_DATA(header), &info, sizeof(info));
    } else {
        in6_pktinfo info{};
        info.ipi6_ifindex = interfaceIndex;
        info.ipi6_addr = reinterpret_cast<sockaddr_in6 *>(&from)->sin6_addr;
        memcpy(CMSG_DATA(header), &info, sizeof(info));
    }
#endif
    QElapsedTimer elapsed;
    elapsed.start();
    if (::sendmsg(fd, &message, 0) != packet.size())
        return Result<EchoSample>::failure(echoError("Send one ICMP echo", errno));
    while (elapsed.elapsed() < timeoutMs) {
        ready = context.check();
        if (!ready)
            return Result<EchoSample>::failure(ready.error());
        pollfd wait{fd, POLLIN, 0};
        int count = ::poll(&wait, 1, int(qMin<qint64>(50, timeoutMs - elapsed.elapsed())));
        if (count < 0) {
            if (errno == EINTR)
                continue;
            return Result<EchoSample>::failure(echoError("Wait for echo reply", errno));
        }
        if (!count)
            continue;
        QByteArray buffer(4096, Qt::Uninitialized);
        sockaddr_storage sender{};
        socklen_t senderSize = sizeof(sender);
        auto received = ::recvfrom(fd, buffer.data(), size_t(buffer.size()), 0,
                                   reinterpret_cast<sockaddr *>(&sender), &senderSize);
        if (received < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return Result<EchoSample>::failure(echoError("Read echo reply", errno));
        }
        buffer.resize(received);
        bool sourceMatches = v4 ? reinterpret_cast<sockaddr_in *>(&sender)->sin_addr.s_addr ==
                                      reinterpret_cast<sockaddr_in *>(&to)->sin_addr.s_addr
                                : memcmp(&reinterpret_cast<sockaddr_in6 *>(&sender)->sin6_addr,
                                         &reinterpret_cast<sockaddr_in6 *>(&to)->sin6_addr, 16) == 0;
        if (!sourceMatches)
            continue;
        int offset = 0;
        if (v4 && buffer.size() >= 20 && (quint8(buffer[0]) >> 4) == 4) {
            offset = (quint8(buffer[0]) & 15) * 4;
            if (offset < 20 || offset > buffer.size())
                continue;
        }
        if (buffer.size() < offset + 8 + marker.size() || quint8(buffer[offset]) != (v4 ? 0 : 129) ||
            buffer[offset + 1] != 0 || buffer[offset + 6] != 0 || buffer[offset + 7] != 1 ||
            buffer.mid(offset + 8, marker.size()) != marker)
            continue;
        return Result<EchoSample>::success({EchoOutcome::Responded, QDateTime::currentDateTimeUtc(),
                                            double(elapsed.nsecsElapsed()) / 1000000.0,
                                            "The selected address replied to one ICMP echo.",
                                            "POSIX.datagram.ICMP"});
    }
    return Result<EchoSample>::success(
        {EchoOutcome::NoReply,
         QDateTime::currentDateTimeUtc(),
         {},
         "No echo reply; filtering or non-response does not establish offline state.",
         "POSIX.datagram.ICMP"});
#endif
}
} // namespace netraxis
