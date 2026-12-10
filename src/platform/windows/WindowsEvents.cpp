#include "WindowsNative.h"
#include "platform/base/NativeWatcher.h"
namespace netraxis {
namespace {
class WindowsWatcher final : public NativeWatcher {
  public:
    ~WindowsWatcher() override { stop(); }
    Status start() override {
        if (interface_ || address_ || route_)
            return success();
        ULONG code = NotifyIpInterfaceChange(AF_UNSPEC, interfaceChanged, this, FALSE, &interface_);
        if (code == NO_ERROR)
            code = NotifyUnicastIpAddressChange(AF_UNSPEC, addressChanged, this, FALSE, &address_);
        if (code == NO_ERROR)
            code = NotifyRouteChange2(AF_UNSPEC, routeChanged, this, FALSE, &route_);
        if (code != NO_ERROR) {
            stop();
            state_ = {code == ERROR_ACCESS_DENIED ? Availability::RequiresElevation
                                                  : Availability::Unsupported,
                      Verification::Failed, windowsError(code, "Subscribe to network changes").message};
            return Status::failure(windowsError(code, "Subscribe to network changes"));
        }
        state_ = {Availability::ReadOnly, Verification::Unverified,
                  "Subscribed to Windows interface, address and route changes."};
        return success();
    }
    void stop() override {
        for (auto *handle : {&interface_, &address_, &route_})
            if (*handle) {
                CancelMibChangeNotify2(*handle);
                *handle = nullptr;
            }
        state_ = {Availability::Unknown, Verification::Skipped,
                  "Native network change subscription stopped."};
    }

  private:
    void publish() {
        QMetaObject::invokeMethod(
            this,
            [this] {
                emit networkChanged(
                    "Windows.NotifyIpInterfaceChange/NotifyUnicastIpAddressChange/NotifyRouteChange2");
            },
            Qt::QueuedConnection);
    }
    static void CALLBACK interfaceChanged(PVOID context, PMIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE) {
        static_cast<WindowsWatcher *>(context)->publish();
    }
    static void CALLBACK addressChanged(PVOID context, PMIB_UNICASTIPADDRESS_ROW, MIB_NOTIFICATION_TYPE) {
        static_cast<WindowsWatcher *>(context)->publish();
    }
    static void CALLBACK routeChanged(PVOID context, PMIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE) {
        static_cast<WindowsWatcher *>(context)->publish();
    }
    HANDLE interface_ = nullptr, address_ = nullptr, route_ = nullptr;
};
} // namespace
std::unique_ptr<NativeWatcher> createWindowsWatcher() { return std::make_unique<WindowsWatcher>(); }
} // namespace netraxis
