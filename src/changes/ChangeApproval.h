#pragma once
#include "ChangePreflight.h"
namespace netraxis {
class ChangeApproval final {
  public:
    static Result<ChangeApproval> issue(const NetworkChangePlan &, const PreflightReport &, bool confirmed);
    Status check(const NetworkChangePlan &) const;
    Status consume(const NetworkChangePlan &) const;

  private:
    struct Grant {
        QUuid planId;
        QByteArray digest;
        QDeadlineTimer expiry;
        std::atomic_bool consumed{false};
    };
    explicit ChangeApproval(std::shared_ptr<Grant> grant) : grant_(std::move(grant)) {}
    std::shared_ptr<Grant> grant_;
};
} // namespace netraxis
