#pragma once
#include "WindowsNative.h"
namespace netraxis {
class WindowsPlatform;
struct WindowsDnsSettings {
    ULONG Version;
    ULONG64 Flags;
    PWSTR Domain, NameServer, SearchList;
    ULONG RegistrationEnabled, RegisterAdapterName, EnableLLMNR, QueryAdapterName;
    PWSTR ProfileNameServer;
};
struct WindowsDnsApi {
    using Get = DWORD(WINAPI *)(GUID, WindowsDnsSettings *);
    using Set = DWORD(WINAPI *)(GUID, const WindowsDnsSettings *);
    using Free = void(WINAPI *)(WindowsDnsSettings *);
    HMODULE module = GetModuleHandleW(L"iphlpapi.dll");
    Get get = module ? reinterpret_cast<Get>(GetProcAddress(module, "GetInterfaceDnsSettings")) : nullptr;
    Set set = module ? reinterpret_cast<Set>(GetProcAddress(module, "SetInterfaceDnsSettings")) : nullptr;
    Free free = module ? reinterpret_cast<Free>(GetProcAddress(module, "FreeInterfaceDnsSettings")) : nullptr;
    bool available() const { return get && set && free; }
};
Result<PlatformChangeValue> windowsAddressDnsConfiguration(WindowsPlatform &platform, PlatformFeature feature,
                                                           const QString &nativeId,
                                                           const TaskContext &context);
Status windowsApplyAddressDns(WindowsPlatform &platform, const PlatformChange &change,
                              const PrivilegePermit &permit, const TaskContext &context);
inline Result<SOCKADDR_INET> windowsSockaddr(const IpAddress &address) {
    SOCKADDR_INET value{};
    if (address.isV4()) {
        value.Ipv4.sin_family = AF_INET;
        value.Ipv4.sin_addr.s_addr = htonl(address.native().toIPv4Address());
    } else {
        value.Ipv6.sin6_family = AF_INET6;
        const auto bytes = address.native().toIPv6Address();
        memcpy(value.Ipv6.sin6_addr.s6_addr, bytes.c, 16);
        if (!address.native().scopeId().isEmpty()) {
            bool ok = false;
            value.Ipv6.sin6_scope_id = address.native().scopeId().toUInt(&ok);
            if (!ok)
                return Result<SOCKADDR_INET>::failure(
                    windowsError(ERROR_INVALID_PARAMETER, "IPv6 interface scope"));
        }
    }
    return Result<SOCKADDR_INET>::success(value);
}
} // namespace netraxis
