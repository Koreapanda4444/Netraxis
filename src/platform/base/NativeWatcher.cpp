#include "NativeWatcher.h"
namespace netraxis {
#ifdef Q_OS_WIN
std::unique_ptr<NativeWatcher> createWindowsWatcher();
#endif
std::unique_ptr<NativeWatcher> createNativeWatcher(){
#ifdef Q_OS_WIN
    return createWindowsWatcher();
#else
    return {};
#endif
}
}
