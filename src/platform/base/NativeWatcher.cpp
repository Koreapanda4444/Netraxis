#include "NativeWatcher.h"
namespace netraxis {
#ifdef Q_OS_WIN
std::unique_ptr<NativeWatcher> createWindowsWatcher();
#elif defined(Q_OS_MACOS)
std::unique_ptr<NativeWatcher> createMacWatcher();
#elif defined(Q_OS_LINUX)
std::unique_ptr<NativeWatcher> createLinuxWatcher();
#endif
std::unique_ptr<NativeWatcher> createNativeWatcher() {
#ifdef Q_OS_WIN
    return createWindowsWatcher();
#elif defined(Q_OS_MACOS)
    return createMacWatcher();
#elif defined(Q_OS_LINUX)
    return createLinuxWatcher();
#else
    return {};
#endif
}
} // namespace netraxis
