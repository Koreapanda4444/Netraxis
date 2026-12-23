#include "CredentialStore.h"
#include <algorithm>
namespace netraxis {
Result<QString> credentialStoreSelfCheck(const TaskContext &task) {
    auto provider = createCredentialStore();
    if (!provider)
        return Result<QString>::failure(provider.error());
    const unsigned char original[]{'N', 'e', 't', 'r', 'a', 'x', 'i', 's', '-', 'c', 'h', 'e', 'c', 'k'};
    const unsigned char changed[]{'N', 'e', 't', 'r', 'a', 'x', 'i', 's', '-', 'u', 'p', 'd', 'a', 't', 'e'};
    SecretValue first(original), second(changed);
    auto created = provider.value()->create(first, task);
    if (!created)
        return Result<QString>::failure(created.error());
    struct Cleanup {
        ICredentialStore &store;
        QUuid reference;
        ~Cleanup() {
            TaskContext context(std::make_shared<std::atomic_bool>(false), QDeadlineTimer(2500));
            store.remove(reference, context);
        }
    } cleanup{*provider.value(), created.value()};
    auto read = provider.value()->read(created.value(), task);
    if (!read)
        return Result<QString>::failure(read.error());
    if (!std::ranges::equal(read.value().bytes(), first.bytes()))
        return Result<QString>::failure({ErrorCode::CorruptData,
                                         "The native credential round trip did not match.", false,
                                         "credential_check"});
    auto updated = provider.value()->update(created.value(), second, task);
    if (!updated)
        return Result<QString>::failure(updated.error());
    auto reread = provider.value()->read(created.value(), task);
    if (!reread)
        return Result<QString>::failure(reread.error());
    if (!std::ranges::equal(reread.value().bytes(), second.bytes()))
        return Result<QString>::failure({ErrorCode::CorruptData,
                                         "The native credential update did not match.", false,
                                         "credential_check"});
    auto removed = provider.value()->remove(created.value(), task);
    if (!removed)
        return Result<QString>::failure(removed.error());
    return Result<QString>::success(
        "Created, read, updated and removed one synthetic credential using the native provider.");
}
} // namespace netraxis
