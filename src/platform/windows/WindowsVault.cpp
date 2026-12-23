#include <QtGlobal>
#include "WindowsNative.h"
#include <dpapi.h>
#include "platform/base/CredentialStore.h"
#include "core/Paths.h"
#include <QFile>
#include <QSaveFile>
#include <QDir>
namespace netraxis {
namespace {
Error vaultError() {
    return {ErrorCode::PermissionDenied,
            "The Windows user credential vault could not complete this operation.", false,
            "credential_store"};
}
class WindowsCredentialStore final : public ICredentialStore {
    Result<QString> path(const QUuid &id) {
        if (id.isNull())
            return Result<QString>::failure(
                {ErrorCode::InvalidInput, "A credential reference is required.", false, "credential_store"});
        auto base = dataDirectory();
        if (!base)
            return base;
        const auto directory = base.value() + "/credentials";
        if (!QDir().mkpath(directory))
            return Result<QString>::failure(vaultError());
        return Result<QString>::success(directory + "/" + id.toString(QUuid::WithoutBraces) + ".dpapi");
    }
    Status store(const QUuid &id, const SecretValue &secret, const TaskContext &task, bool replace) {
        auto ready = task.check();
        if (!ready)
            return ready;
        if (secret.bytes().empty() || secret.bytes().size() > 65536)
            return Status::failure({ErrorCode::InvalidInput,
                                    "Credential size is outside the supported range.", false,
                                    "credential_store"});
        auto filename = path(id);
        if (!filename)
            return Status::failure(filename.error());
        if (QFile::exists(filename.value()) != replace)
            return Status::failure(
                {ErrorCode::Conflict, "The credential reference changed.", false, "credential_store"});
        DATA_BLOB input{DWORD(secret.bytes().size()), const_cast<BYTE *>(secret.bytes().data())}, output{};
        QByteArray tag("Netraxis.UserCredential.v1");
        DATA_BLOB entropy{DWORD(tag.size()), reinterpret_cast<BYTE *>(tag.data())};
        if (!CryptProtectData(&input, L"Netraxis user credential", &entropy, nullptr, nullptr,
                              CRYPTPROTECT_UI_FORBIDDEN, &output))
            return Status::failure(vaultError());
        QByteArray encrypted(reinterpret_cast<char *>(output.pbData), output.cbData);
        LocalFree(output.pbData);
        ready = task.check();
        if (!ready)
            return ready;
        QSaveFile file(filename.value());
        file.setDirectWriteFallback(false);
        if (!file.open(QIODevice::WriteOnly) ||
            !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) ||
            file.write(encrypted) != encrypted.size() || !file.commit())
            return Status::failure(vaultError());
        return success();
    }

  public:
    Result<QUuid> create(const SecretValue &secret, const TaskContext &task) override {
        const auto id = QUuid::createUuid();
        auto saved = store(id, secret, task, false);
        return saved ? Result<QUuid>::success(id) : Result<QUuid>::failure(saved.error());
    }
    Result<SecretValue> read(const QUuid &id, const TaskContext &task) override {
        auto ready = task.check();
        if (!ready)
            return Result<SecretValue>::failure(ready.error());
        auto filename = path(id);
        if (!filename)
            return Result<SecretValue>::failure(filename.error());
        QFile file(filename.value());
        if (!file.open(QIODevice::ReadOnly) || file.size() > 131072)
            return Result<SecretValue>::failure(vaultError());
        auto encrypted = file.readAll();
        DATA_BLOB input{DWORD(encrypted.size()), reinterpret_cast<BYTE *>(encrypted.data())}, output{};
        QByteArray tag("Netraxis.UserCredential.v1");
        DATA_BLOB entropy{DWORD(tag.size()), reinterpret_cast<BYTE *>(tag.data())};
        if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                                &output))
            return Result<SecretValue>::failure(vaultError());
        if (output.cbData == 0 || output.cbData > 65536) {
            SecureZeroMemory(output.pbData, output.cbData);
            LocalFree(output.pbData);
            return Result<SecretValue>::failure(vaultError());
        }
        SecretValue value(std::span<const unsigned char>(output.pbData, output.cbData));
        SecureZeroMemory(output.pbData, output.cbData);
        LocalFree(output.pbData);
        ready = task.check();
        return ready ? Result<SecretValue>::success(std::move(value))
                     : Result<SecretValue>::failure(ready.error());
    }
    Status update(const QUuid &id, const SecretValue &secret, const TaskContext &task) override {
        return store(id, secret, task, true);
    }
    Status remove(const QUuid &id, const TaskContext &task) override {
        auto ready = task.check();
        if (!ready)
            return ready;
        auto filename = path(id);
        if (!filename)
            return Status::failure(filename.error());
        return !QFile::exists(filename.value()) || QFile::remove(filename.value())
                   ? success()
                   : Status::failure(vaultError());
    }
};
} // namespace
std::unique_ptr<ICredentialStore> createWindowsCredentialStore() {
    return std::make_unique<WindowsCredentialStore>();
}
} // namespace netraxis
