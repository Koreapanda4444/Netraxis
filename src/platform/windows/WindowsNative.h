#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include "platform/base/NativeSupport.h"
#include "platform/base/NativeNormalization.h"
namespace netraxis {
inline Error windowsError(ULONG code, const QString &operation) {
    return {code == ERROR_ACCESS_DENIED   ? ErrorCode::PermissionDenied
            : code == ERROR_NOT_SUPPORTED ? ErrorCode::Unsupported
                                          : ErrorCode::Network,
            operation + QString(" failed (Windows error %1).").arg(code), true, "windows"};
}
inline Result<QByteArray> windowsAdapters(const TaskContext &context) {
    ULONG size = 16384;
    for (int attempt = 0; attempt < 8; ++attempt) {
        auto ready = context.check();
        if (!ready)
            return Result<QByteArray>::failure(ready.error());
        if (size > 16 * 1024 * 1024)
            return Result<QByteArray>::failure(windowsError(ERROR_BUFFER_OVERFLOW, "Adapter inventory"));
        QByteArray buffer(int(size), Qt::Uninitialized);
        auto code =
            GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_ALL_INTERFACES,
                                 nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buffer.data()), &size);
        if (code == NO_ERROR)
            return Result<QByteArray>::success(std::move(buffer));
        if (code != ERROR_BUFFER_OVERFLOW)
            return Result<QByteArray>::failure(windowsError(code, "Adapter inventory"));
    }
    return Result<QByteArray>::failure(windowsError(ERROR_RETRY, "Adapter inventory"));
}
inline Result<IpAddress> windowsAddress(const SOCKADDR *address) {
    if (!address)
        return Result<IpAddress>::failure(windowsError(ERROR_INVALID_DATA, "Native address"));
    if (address->sa_family == AF_INET) {
        auto *a = reinterpret_cast<const sockaddr_in *>(address);
        return IpAddress::parse(QHostAddress(ntohl(a->sin_addr.s_addr)).toString());
    }
    if (address->sa_family == AF_INET6) {
        auto *a = reinterpret_cast<const sockaddr_in6 *>(address);
        Q_IPV6ADDR bytes;
        memcpy(bytes.c, a->sin6_addr.s6_addr, 16);
        QHostAddress value(bytes);
        if (a->sin6_scope_id)
            value.setScopeId(QString::number(a->sin6_scope_id));
        return IpAddress::parse(value.toString());
    }
    return Result<IpAddress>::failure(windowsError(ERROR_INVALID_DATA, "Native address family"));
}
inline InterfaceKind windowsKind(ULONG type) {
    switch (type) {
    case IF_TYPE_ETHERNET_CSMACD:
        return InterfaceKind::Ethernet;
    case IF_TYPE_IEEE80211:
        return InterfaceKind::Wireless;
    case IF_TYPE_SOFTWARE_LOOPBACK:
        return InterfaceKind::Loopback;
    case IF_TYPE_TUNNEL:
    case IF_TYPE_PPP:
        return InterfaceKind::Tunnel;
    default:
        return InterfaceKind::Unknown;
    }
}
inline QString windowsNativeId(const IP_ADAPTER_ADDRESSES &adapter) {
    return QString::number(adapter.IfIndex ? adapter.IfIndex : adapter.Ipv6IfIndex);
}
} // namespace netraxis
