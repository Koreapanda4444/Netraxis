#pragma once
#include "core/TaskManager.h"
#include <QUuid>
#include <memory>
#include <span>
#include <vector>
namespace netraxis {
// Secret bytes are move-only, never serialized, and wiped when their owner is destroyed.
class SecretValue final {
  public:
    explicit SecretValue(std::span<const unsigned char> bytes) : bytes_(bytes.begin(), bytes.end()) {}
    ~SecretValue() { wipe(); }
    SecretValue(const SecretValue &) = delete;
    SecretValue &operator=(const SecretValue &) = delete;
    SecretValue(SecretValue &&other) noexcept : bytes_(std::move(other.bytes_)) {}
    SecretValue &operator=(SecretValue &&other) noexcept {
        if (this != &other) {
            wipe();
            bytes_ = std::move(other.bytes_);
        }
        return *this;
    }
    std::span<const unsigned char> bytes() const { return bytes_; }

  private:
    void wipe() noexcept {
        volatile unsigned char *p = bytes_.data();
        for (size_t i = 0; i < bytes_.size(); ++i)
            p[i] = 0;
    }
    std::vector<unsigned char> bytes_;
};
class ICredentialStore {
  public:
    virtual ~ICredentialStore() = default;
    virtual Result<QUuid> create(const SecretValue &secret, const TaskContext &context) = 0;
    virtual Result<SecretValue> read(const QUuid &reference, const TaskContext &context) = 0;
    virtual Status update(const QUuid &reference, const SecretValue &secret, const TaskContext &context) = 0;
    virtual Status remove(const QUuid &reference, const TaskContext &context) = 0;
};
Result<std::unique_ptr<ICredentialStore>> createCredentialStore();
Result<QString> credentialStoreSelfCheck(const TaskContext &task);
} // namespace netraxis
