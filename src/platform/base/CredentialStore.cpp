#include "CredentialStore.h"
namespace netraxis {
#ifdef Q_OS_MACOS
std::unique_ptr<ICredentialStore> createMacCredentialStore();
#elif defined(Q_OS_WIN)
std::unique_ptr<ICredentialStore> createWindowsCredentialStore();
#elif defined(Q_OS_LINUX)
std::unique_ptr<ICredentialStore> createLinuxCredentialStore();
#endif
Result<std::unique_ptr<ICredentialStore>> createCredentialStore() {
#ifdef Q_OS_MACOS
    return Result<std::unique_ptr<ICredentialStore>>::success(createMacCredentialStore());
#elif defined(Q_OS_WIN)
    return Result<std::unique_ptr<ICredentialStore>>::success(createWindowsCredentialStore());
#elif defined(Q_OS_LINUX)
    return Result<std::unique_ptr<ICredentialStore>>::success(createLinuxCredentialStore());
#else
    return Result<std::unique_ptr<ICredentialStore>>::failure(
        {ErrorCode::Unsupported, "A native credential provider is not implemented for this platform yet.",
         false, "credential_store"});
#endif
}
} // namespace netraxis
