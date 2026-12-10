#pragma once
#include "WindowsNative.h"
#include <netfw.h>
namespace netraxis {
struct ComApartment {
    HRESULT status = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    ~ComApartment() {
        if (SUCCEEDED(status))
            CoUninitialize();
    }
    bool valid() const { return SUCCEEDED(status) || status == RPC_E_CHANGED_MODE; }
};
template <class T> struct ComPtr {
    T *value = nullptr;
    ~ComPtr() {
        if (value)
            value->Release();
    }
    T *operator->() const { return value; }
    T **address() { return &value; }
    explicit operator bool() const { return value != nullptr; }
};
inline QString comString(BSTR value) {
    return value ? QString::fromWCharArray(value, int(SysStringLen(value))) : QString();
}
struct ScopedBstr {
    BSTR value = nullptr;
    ScopedBstr() = default;
    explicit ScopedBstr(const QString &text)
        : value(SysAllocStringLen(reinterpret_cast<const OLECHAR *>(text.utf16()), UINT(text.size()))) {}
    ~ScopedBstr() { SysFreeString(value); }
    BSTR *address() { return &value; }
    QString text() const { return comString(value); }
};
inline Error comError(HRESULT code, const QString &operation) {
    return {code == E_ACCESSDENIED ? ErrorCode::PermissionDenied : ErrorCode::Network,
            operation + QString(" failed (HRESULT 0x%1).").arg(quint32(code), 8, 16, QLatin1Char('0')), false,
            "windows_firewall"};
}
} // namespace netraxis
