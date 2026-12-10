#include "WindowsNative.h"
#include "WindowsPlatform.h"
namespace netraxis {
namespace {
Result<QByteArray> socketTable(bool tcp, ULONG family, const TaskContext &context) {
    DWORD size = 0;
    for (int i = 0; i < 8; ++i) {
        auto ready = context.check();
        if (!ready)
            return Result<QByteArray>::failure(ready.error());
        if (size > 64 * 1024 * 1024)
            return Result<QByteArray>::failure(windowsError(ERROR_BUFFER_OVERFLOW, "Socket inventory"));
        QByteArray buffer(int(qMax<DWORD>(size, 4)), Qt::Uninitialized);
        auto code = tcp ? GetExtendedTcpTable(buffer.data(), &size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0)
                        : GetExtendedUdpTable(buffer.data(), &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        if (code == NO_ERROR)
            return Result<QByteArray>::success(std::move(buffer));
        if (code != ERROR_INSUFFICIENT_BUFFER)
            return Result<QByteArray>::failure(windowsError(code, "Socket inventory"));
    }
    return Result<QByteArray>::failure(windowsError(ERROR_RETRY, "Socket inventory"));
}
QString tcpState(DWORD state) {
    switch (state) {
    case MIB_TCP_STATE_LISTEN:
        return "LISTEN";
    case MIB_TCP_STATE_ESTAB:
        return "ESTABLISHED";
    case MIB_TCP_STATE_SYN_SENT:
        return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD:
        return "SYN_RECEIVED";
    case MIB_TCP_STATE_FIN_WAIT1:
        return "FIN_WAIT_1";
    case MIB_TCP_STATE_FIN_WAIT2:
        return "FIN_WAIT_2";
    case MIB_TCP_STATE_CLOSE_WAIT:
        return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING:
        return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK:
        return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT:
        return "TIME_WAIT";
    case MIB_TCP_STATE_CLOSED:
        return "CLOSED";
    default:
        return "UNKNOWN";
    }
}
IpAddress address4(DWORD address) {
    return IpAddress::parse(QHostAddress(ntohl(address)).toString()).value();
}
IpAddress address6(const UCHAR *address, DWORD scope) {
    Q_IPV6ADDR bytes;
    memcpy(bytes.c, address, 16);
    QHostAddress value(bytes);
    if (scope)
        value.setScopeId(QString::number(scope));
    return IpAddress::parse(value.toString()).value();
}
template <class Table> bool validTable(const QByteArray &buffer, const Table *table) {
    return buffer.size() >= int(offsetof(Table, table)) &&
           quint64(table->dwNumEntries) <=
               quint64(buffer.size() - int(offsetof(Table, table))) / sizeof(table->table[0]);
}
} // namespace
Result<QVector<Observation<SocketObservation>>> WindowsPlatform::sockets(const TaskContext &context) {
    QVector<Observation<SocketObservation>> result;
    auto append = [&](SocketObservation value) {
        auto key = QString::number(result.size());
        result.push_back(nativeObservation(std::move(value), descriptor(), "socket/" + key,
                                           "Windows.GetExtendedTcpUdpTable"));
    };
    for (auto family : {ULONG(AF_INET), ULONG(AF_INET6)})
        for (bool tcp : {true, false}) {
            auto buffer = socketTable(tcp, family, context);
            if (!buffer)
                return Result<QVector<Observation<SocketObservation>>>::failure(buffer.error());
            if (tcp && family == AF_INET) {
                auto *table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID *>(buffer.value().constData());
                if (!validTable(buffer.value(), table))
                    return Result<QVector<Observation<SocketObservation>>>::failure(
                        windowsError(ERROR_INVALID_DATA, "TCP table"));
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto &r = table->table[i];
                    append({Transport::Tcp,
                            address4(r.dwLocalAddr),
                            address4(r.dwRemoteAddr),
                            ntohs(u_short(r.dwLocalPort)),
                            ntohs(u_short(r.dwRemotePort)),
                            tcpState(r.dwState),
                            r.dwOwningPid,
                            {},
                            false});
                }
            } else if (tcp) {
                auto *table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID *>(buffer.value().constData());
                if (!validTable(buffer.value(), table))
                    return Result<QVector<Observation<SocketObservation>>>::failure(
                        windowsError(ERROR_INVALID_DATA, "TCP6 table"));
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto &r = table->table[i];
                    append({Transport::Tcp,
                            address6(r.ucLocalAddr, r.dwLocalScopeId),
                            address6(r.ucRemoteAddr, r.dwRemoteScopeId),
                            ntohs(u_short(r.dwLocalPort)),
                            ntohs(u_short(r.dwRemotePort)),
                            tcpState(r.dwState),
                            r.dwOwningPid,
                            {},
                            false});
                }
            } else if (family == AF_INET) {
                auto *table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID *>(buffer.value().constData());
                if (!validTable(buffer.value(), table))
                    return Result<QVector<Observation<SocketObservation>>>::failure(
                        windowsError(ERROR_INVALID_DATA, "UDP table"));
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto &r = table->table[i];
                    append({Transport::Udp,
                            address4(r.dwLocalAddr),
                            {},
                            ntohs(u_short(r.dwLocalPort)),
                            0,
                            "BOUND",
                            r.dwOwningPid,
                            {},
                            false});
                }
            } else {
                auto *table = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID *>(buffer.value().constData());
                if (!validTable(buffer.value(), table))
                    return Result<QVector<Observation<SocketObservation>>>::failure(
                        windowsError(ERROR_INVALID_DATA, "UDP6 table"));
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto &r = table->table[i];
                    append({Transport::Udp,
                            address6(r.ucLocalAddr, r.dwLocalScopeId),
                            {},
                            ntohs(u_short(r.dwLocalPort)),
                            0,
                            "BOUND",
                            r.dwOwningPid,
                            {},
                            false});
                }
            }
            auto ready = context.check();
            if (!ready)
                return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
        }
    QHash<quint64, QPair<QString, ErrorCode>> processCache;
    for (auto &observation : result) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<SocketObservation>>>::failure(ready.error());
        auto pid = observation.value.processId;
        if (!processCache.contains(pid)) {
            QString path;
            ErrorCode failure = ErrorCode::PermissionDenied;
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, DWORD(pid));
            if (process) {
                QVector<wchar_t> text(32768);
                DWORD length = DWORD(text.size());
                if (QueryFullProcessImageNameW(process, 0, text.data(), &length))
                    path = QString::fromWCharArray(text.constData(), int(length));
                else
                    failure = GetLastError() == ERROR_ACCESS_DENIED ? ErrorCode::PermissionDenied
                                                                    : ErrorCode::Conflict;
                CloseHandle(process);
            } else if (GetLastError() != ERROR_ACCESS_DENIED)
                failure = ErrorCode::Conflict;
            processCache.insert(pid, {path, failure});
        }
        const auto process = processCache.value(pid);
        observation.value.executable = process.first;
        observation.value.processVisible = !process.first.isEmpty();
        if (!observation.value.processVisible)
            observation.evidence.errorCode = process.second;
    }
    return Result<QVector<Observation<SocketObservation>>>::success(result);
}
} // namespace netraxis
