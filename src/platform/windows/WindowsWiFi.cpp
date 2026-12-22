#include "WindowsNative.h"
#include <wlanapi.h>
#include "WindowsPlatform.h"
namespace netraxis {
Result<QVector<Observation<WiFiObservation>>> WindowsPlatform::wifi(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<WiFiObservation>>>::failure(ready.error());
    DWORD version = 0;
    HANDLE handle = nullptr;
    auto code = WlanOpenHandle(2, nullptr, &version, &handle);
    if (code != ERROR_SUCCESS)
        return Result<QVector<Observation<WiFiObservation>>>::failure(windowsError(code, "Open WLAN client"));
    struct Client {
        HANDLE h;
        ~Client() { WlanCloseHandle(h, nullptr); }
    } client{handle};
    WLAN_INTERFACE_INFO_LIST *raw = nullptr;
    code = WlanEnumInterfaces(handle, nullptr, &raw);
    if (code != ERROR_SUCCESS)
        return Result<QVector<Observation<WiFiObservation>>>::failure(windowsError(code, "WLAN inventory"));
    std::unique_ptr<WLAN_INTERFACE_INFO_LIST, decltype(&WlanFreeMemory)> list(raw, WlanFreeMemory);
    QVector<Observation<WiFiObservation>> result;
    for (DWORD i = 0; i < raw->dwNumberOfItems; ++i) {
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<WiFiObservation>>>::failure(ready.error());
        const auto &nic = raw->InterfaceInfo[i];
        NET_LUID luid{};
        NET_IFINDEX index = 0;
        if (ConvertInterfaceGuidToLuid(&nic.InterfaceGuid, &luid) != NO_ERROR ||
            ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR)
            continue;
        WiFiObservation value;
        value.nativeInterfaceId = QString::number(index);
        value.connected = nic.isState == wlan_interface_state_connected;
        std::optional<ErrorCode> partial;
        if (value.connected.value_or(false)) {
            DWORD size = 0;
            PVOID data = nullptr;
            WLAN_OPCODE_VALUE_TYPE type{};
            code = WlanQueryInterface(handle, &nic.InterfaceGuid, wlan_intf_opcode_current_connection,
                                      nullptr, &size, &data, &type);
            if (code == ERROR_SUCCESS && data && size >= sizeof(WLAN_CONNECTION_ATTRIBUTES)) {
                auto *attributes = static_cast<WLAN_CONNECTION_ATTRIBUTES *>(data);
                const auto &a = attributes->wlanAssociationAttributes;
                value.ssid = QByteArray(reinterpret_cast<const char *>(a.dot11Ssid.ucSSID),
                                        int(qMin<ULONG>(a.dot11Ssid.uSSIDLength, 32)));
                value.bssid = QByteArray(reinterpret_cast<const char *>(a.dot11Bssid), 6);
                value.receiveBitsPerSecond = quint64(a.ulRxRate) * 1000;
                value.transmitBitsPerSecond = quint64(a.ulTxRate) * 1000;
            } else
                partial = code == ERROR_ACCESS_DENIED ? ErrorCode::PermissionDenied : ErrorCode::Network;
            if (data)
                WlanFreeMemory(data);
            data = nullptr;
            size = 0;
            if (WlanQueryInterface(handle, &nic.InterfaceGuid, wlan_intf_opcode_rssi, nullptr, &size, &data,
                                   &type) == ERROR_SUCCESS &&
                data && size >= sizeof(LONG))
                value.signalDbm = *static_cast<LONG *>(data);
            if (data)
                WlanFreeMemory(data);
            data = nullptr;
            size = 0;
            if (WlanQueryInterface(handle, &nic.InterfaceGuid, wlan_intf_opcode_channel_number, nullptr,
                                   &size, &data, &type) == ERROR_SUCCESS &&
                data && size >= sizeof(ULONG))
                value.channel = *static_cast<ULONG *>(data);
            if (data)
                WlanFreeMemory(data);
        }
        // Read the existing WLAN BSS cache only; never start a radio scan.
        if (value.bssid.size() == 6) {
            WLAN_BSS_LIST *cached = nullptr;
            auto bssCode = WlanGetNetworkBssList(handle, &nic.InterfaceGuid, nullptr, dot11_BSS_type_any,
                                                 FALSE, nullptr, &cached);
            if (bssCode == ERROR_SUCCESS && cached) {
                auto available = cached->dwTotalSize >= offsetof(WLAN_BSS_LIST, wlanBssEntries)
                                     ? (cached->dwTotalSize - offsetof(WLAN_BSS_LIST, wlanBssEntries)) /
                                           sizeof(WLAN_BSS_ENTRY)
                                     : 0;
                for (DWORD n = 0; n < qMin<DWORD>(cached->dwNumberOfItems, available); ++n) {
                    const auto &entry = cached->wlanBssEntries[n];
                    if (QByteArray(reinterpret_cast<const char *>(entry.dot11Bssid), 6) == value.bssid &&
                        entry.ulChCenterFrequency >= 2000000 && entry.ulChCenterFrequency <= 7200000) {
                        value.frequencyMHz = entry.ulChCenterFrequency / 1000;
                        break;
                    }
                }
            }
            if (cached)
                WlanFreeMemory(cached);
        }
        result.push_back(nativeObservation(value, descriptor(), "wifi/" + value.nativeInterfaceId,
                                           "Windows.WlanQueryInterface", partial));
    }
    return Result<QVector<Observation<WiFiObservation>>>::success(result);
}
} // namespace netraxis
