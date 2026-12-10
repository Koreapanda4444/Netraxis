#include "MacNative.h"
#include "platform/base/CredentialStore.h"
#include <Security/Security.h>
namespace netraxis {
namespace {
Error keychainError(OSStatus code) {
    // Do not include queries, secret bytes or user-provided account data in errors.
    CFHandle<CFStringRef> message(SecCopyErrorMessageString(code, nullptr));
    auto type =
        code == errSecItemNotFound ? ErrorCode::Conflict
        : code == errSecAuthFailed || code == errSecInteractionNotAllowed || code == errSecUserCanceled
            ? ErrorCode::Authentication
        : code == errSecMissingEntitlement ? ErrorCode::PermissionDenied
                                           : ErrorCode::Storage;
    return {type, "Keychain operation failed (" + QString::number(code) + "): " + macString(message.get()),
            false, "macos_keychain"};
}
Status validSecret(const SecretValue &secret) {
    return secret.bytes().empty() || secret.bytes().size() > 64 * 1024
               ? Status::failure({ErrorCode::InvalidInput,
                                  "Credentials must contain between 1 and 65536 bytes.", false,
                                  "credential_store"})
               : success();
}
NSMutableDictionary *query(const QUuid &reference) {
    auto account = reference.toString(QUuid::WithoutBraces).toUtf8();
    return [@{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : @"io.netraxis.credentials",
        (__bridge id)kSecAttrAccount : [NSString stringWithUTF8String:account.constData()],
        (__bridge id)kSecUseDataProtectionKeychain : @YES,
        (__bridge id)kSecAttrSynchronizable : @NO,
        (__bridge id)kSecUseAuthenticationUI : (__bridge id)kSecUseAuthenticationUIFail
    } mutableCopy];
}
Status validReference(const QUuid &reference) {
    return reference.isNull()
               ? Status::failure({ErrorCode::InvalidInput, "A non-null credential reference is required.",
                                  false, "credential_store"})
               : success();
}
class MacCredentialStore final : public ICredentialStore {
  public:
    Result<QUuid> create(const SecretValue &secret, const TaskContext &context) override {
        auto ready = context.check();
        if (!ready)
            return Result<QUuid>::failure(ready.error());
        auto valid = validSecret(secret);
        if (!valid)
            return Result<QUuid>::failure(valid.error());
        @autoreleasepool {
            auto reference = QUuid::createUuid();
            auto value = query(reference);
            value[(__bridge id)kSecAttrAccessible] =
                (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
            NSData *data =
                [[NSData alloc] initWithBytesNoCopy:const_cast<unsigned char *>(secret.bytes().data())
                                             length:secret.bytes().size()
                                       freeWhenDone:NO];
            value[(__bridge id)kSecValueData] = data;
            auto code = SecItemAdd((__bridge CFDictionaryRef)value, nullptr);
            return code == errSecSuccess ? Result<QUuid>::success(reference)
                                         : Result<QUuid>::failure(keychainError(code));
        }
    }
    Result<SecretValue> read(const QUuid &reference, const TaskContext &context) override {
        auto ready = context.check();
        if (!ready)
            return Result<SecretValue>::failure(ready.error());
        auto valid = validReference(reference);
        if (!valid)
            return Result<SecretValue>::failure(valid.error());
        @autoreleasepool {
            auto value = query(reference);
            value[(__bridge id)kSecReturnData] = @YES;
            value[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
            CFTypeRef raw = nullptr;
            auto code = SecItemCopyMatching((__bridge CFDictionaryRef)value, &raw);
            CFHandle<CFTypeRef> result(raw);
            if (code != errSecSuccess)
                return Result<SecretValue>::failure(keychainError(code));
            if (!raw || CFGetTypeID(raw) != CFDataGetTypeID())
                return Result<SecretValue>::failure(keychainError(errSecDecode));
            auto data = static_cast<CFDataRef>(raw);
            auto length = CFDataGetLength(data);
            if (length < 1 || length > 65536)
                return Result<SecretValue>::failure(keychainError(errSecDecode));
            return Result<SecretValue>::success(SecretValue({CFDataGetBytePtr(data), size_t(length)}));
        }
    }
    Status update(const QUuid &reference, const SecretValue &secret, const TaskContext &context) override {
        auto ready = context.check();
        if (!ready)
            return ready;
        auto valid = validReference(reference);
        if (!valid)
            return valid;
        valid = validSecret(secret);
        if (!valid)
            return valid;
        @autoreleasepool {
            NSData *data =
                [[NSData alloc] initWithBytesNoCopy:const_cast<unsigned char *>(secret.bytes().data())
                                             length:secret.bytes().size()
                                       freeWhenDone:NO];
            NSDictionary *changes = @{(__bridge id)kSecValueData : data};
            auto code =
                SecItemUpdate((__bridge CFDictionaryRef)query(reference), (__bridge CFDictionaryRef)changes);
            return code == errSecSuccess ? success() : Status::failure(keychainError(code));
        }
    }
    Status remove(const QUuid &reference, const TaskContext &context) override {
        auto ready = context.check();
        if (!ready)
            return ready;
        auto valid = validReference(reference);
        if (!valid)
            return valid;
        @autoreleasepool {
            auto code = SecItemDelete((__bridge CFDictionaryRef)query(reference));
            return code == errSecSuccess || code == errSecItemNotFound ? success()
                                                                       : Status::failure(keychainError(code));
        }
    }
};
} // namespace
std::unique_ptr<ICredentialStore> createMacCredentialStore() {
    return std::make_unique<MacCredentialStore>();
}
} // namespace netraxis
