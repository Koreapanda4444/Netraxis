#include "MacPlatform.h"
#include "MacNative.h"
#include <libproc.h>
#include <sys/proc_info.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <QSet>
namespace netraxis {
namespace {
std::optional<IpAddress> socketAddress(const in_sockinfo &info, bool local) {
    char text[INET6_ADDRSTRLEN]{};
    int family = info.insi_vflag & INI_IPV4 ? AF_INET : AF_INET6;
    const void *bytes = family == AF_INET
                            ? (local ? static_cast<const void *>(&info.insi_laddr.ina_46.i46a_addr4)
                                     : static_cast<const void *>(&info.insi_faddr.ina_46.i46a_addr4))
                            : (local ? static_cast<const void *>(&info.insi_laddr.ina_6)
                                     : static_cast<const void *>(&info.insi_faddr.ina_6));
    if (!inet_ntop(family, bytes, text, sizeof(text)))
        return {};
    auto value = QString::fromLatin1(text);
    if (family == AF_INET6 && info.insi_v6.in6_ifindex &&
        IN6_IS_ADDR_LINKLOCAL(static_cast<const in6_addr *>(bytes)))
        value += "%" + QString::number(info.insi_v6.in6_ifindex);
    auto parsed = IpAddress::parse(value);
    return parsed ? std::optional<IpAddress>(parsed.value()) : std::nullopt;
}
QString tcpState(int state) {
    static const QStringList names = {"closed",      "listen",     "syn_sent",   "syn_received",
                                      "established", "close_wait", "fin_wait_1", "closing",
                                      "last_ack",    "fin_wait_2", "time_wait"};
    return state >= 0 && state < names.size() ? names[state] : "unknown";
}
} // namespace
Result<QVector<Observation<SocketObservation>>> MacPlatform::sockets(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
    int count = proc_listallpids(nullptr, 0);
    if (count <= 0)
        return Result<QVector<Observation<SocketObservation>>>::failure(
            macPosixError("List process identifiers", errno));
    if (count > 100000)
        return Result<QVector<Observation<SocketObservation>>>::failure(
            macPosixError("Process inventory limit", EOVERFLOW));
    QVector<pid_t> pids(count + 4096);
    int returned = proc_listallpids(pids.data(), pids.size() * sizeof(pid_t));
    if (returned <= 0)
        return Result<QVector<Observation<SocketObservation>>>::failure(
            macPosixError("Read process identifiers", errno));
    if (returned >= pids.size())
        return Result<QVector<Observation<SocketObservation>>>::failure(
            {ErrorCode::Conflict, "Process inventory changed beyond the bounded buffer.", true,
             "macos_libproc"});
    pids.resize(returned);
    QVector<Observation<SocketObservation>> result;
    QSet<QString> seen;
    bool denied = false;
    int examined = 0;
    for (auto pid : pids) {
        if (pid <= 0)
            continue;
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
        int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
        if (size <= 0) {
            if (errno == EPERM || errno == EACCES)
                denied = true;
            continue;
        }
        if (size > 16 * 1024 * 1024)
            return Result<QVector<Observation<SocketObservation>>>::failure(
                macPosixError("Process descriptor limit", EOVERFLOW));
        QVector<proc_fdinfo> fds(size / sizeof(proc_fdinfo) + 128);
        int actual = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), fds.size() * sizeof(proc_fdinfo));
        if (actual <= 0) {
            if (errno == EPERM || errno == EACCES)
                denied = true;
            continue;
        }
        if (actual >= fds.size() * qsizetype(sizeof(proc_fdinfo)))
            return Result<QVector<Observation<SocketObservation>>>::failure(
                {ErrorCode::Conflict, "Process descriptor inventory changed during collection.", true,
                 "macos_libproc"});
        fds.resize(actual / sizeof(proc_fdinfo));
        char path[PROC_PIDPATHINFO_MAXSIZE]{};
        bool pathVisible = proc_pidpath(pid, path, sizeof(path)) > 0;
        for (const auto &fd : fds) {
            if (++examined > 1000000)
                return Result<QVector<Observation<SocketObservation>>>::failure(
                    macPosixError("Socket inventory limit", EOVERFLOW));
            if (examined % 32 == 0) {
                ready = context.check();
                if (!ready)
                    return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
            }
            if (fd.proc_fdtype != PROX_FDTYPE_SOCKET)
                continue;
            socket_fdinfo native{};
            if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &native, sizeof(native)) !=
                sizeof(native)) {
                if (errno == EPERM || errno == EACCES)
                    denied = true;
                continue;
            }
            auto &socket = native.psi;
            if (socket.soi_family != AF_INET && socket.soi_family != AF_INET6)
                continue;
            if (socket.soi_protocol != IPPROTO_TCP && socket.soi_protocol != IPPROTO_UDP)
                continue;
            if (socket.soi_kind != SOCKINFO_TCP && socket.soi_kind != SOCKINFO_IN)
                continue;
            auto key = QString::number(pid) + "/" + QString::number(socket.soi_so);
            if (seen.contains(key))
                continue;
            seen.insert(key);
            auto info = socket.soi_kind == SOCKINFO_TCP ? socket.soi_proto.pri_tcp.tcpsi_ini
                                                        : socket.soi_proto.pri_in;
            SocketObservation value;
            value.transport = socket.soi_protocol == IPPROTO_TCP ? Transport::Tcp : Transport::Udp;
            value.localAddress = socketAddress(info, true);
            value.remoteAddress = socketAddress(info, false);
            value.localPort = ntohs(quint16(info.insi_lport));
            value.remotePort = ntohs(quint16(info.insi_fport));
            value.state =
                socket.soi_kind == SOCKINFO_TCP ? tcpState(socket.soi_proto.pri_tcp.tcpsi_state) : "bound";
            value.processId = pid;
            value.executable = pathVisible ? QString::fromUtf8(path) : QString();
            value.processVisible = pathVisible;
            result.push_back(
                nativeObservation(value, descriptor(), "socket/" + key, "macOS.libproc",
                                  pathVisible ? std::nullopt : std::optional(ErrorCode::PermissionDenied)));
            if (result.size() > 100000)
                return Result<QVector<Observation<SocketObservation>>>::failure(
                    macPosixError("Socket record limit", EOVERFLOW));
        }
    }
    if (denied) {
        if (result.isEmpty())
            return Result<QVector<Observation<SocketObservation>>>::failure(
                macPosixError("No permitted process sockets were readable", EACCES));
        for (auto &item : result)
            item.evidence.errorCode = ErrorCode::PermissionDenied;
    }
    return Result<QVector<Observation<SocketObservation>>>::success(result);
}
} // namespace netraxis
