#include "CredentialStore.h"
namespace netraxis {
#ifdef Q_OS_MACOS
std::unique_ptr<ICredentialStore> createMacCredentialStore();
#endif
Result<std::unique_ptr<ICredentialStore>> createCredentialStore() {
#ifdef Q_OS_MACOS
    return Result<std::unique_ptr<ICredentialStore>>::success(createMacCredentialStore());
#else
    return Result<std::unique_ptr<ICredentialStore>>::failure(
        {ErrorCode::Unsupported, "A native credential provider is not implemented for this platform yet.",
         false, "credential_store"});
#endif
}
} // namespace netraxis
