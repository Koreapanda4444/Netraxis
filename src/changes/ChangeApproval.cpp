#include "ChangeApproval.h"
namespace netraxis {
namespace {
Status denied() {
    return Status::failure(
        {ErrorCode::PermissionDenied,
         "Explicit approval is missing, stale, already consumed or does not match this exact plan.", false,
         "change_approval"});
}
} // namespace
Result<ChangeApproval> ChangeApproval::issue(const NetworkChangePlan &p, const PreflightReport &r,
                                             bool confirmed) {
    auto age = r.checkedAt.msecsTo(QDateTime::currentDateTimeUtc());
    if (!confirmed || !p.validate() || !r.ready() || r.planId != p.id() || r.planDigest != p.digest() ||
        !sameChangeContext(r.context, p.context()) || age < 0 || age > 30000 ||
        r.steps.size() != p.steps().size())
        return Result<ChangeApproval>::failure(denied().error());
    for (qsizetype i = 0; i < r.steps.size(); ++i)
        if (r.steps[i].stepId != p.steps()[i].setting.id)
            return Result<ChangeApproval>::failure(denied().error());
    auto g = std::make_shared<Grant>();
    g->planId = p.id();
    g->digest = p.digest();
    g->expiry = QDeadlineTimer(30000);
    return Result<ChangeApproval>::success(ChangeApproval(g));
}
Status ChangeApproval::check(const NetworkChangePlan &p) const {
    if (!grant_ || grant_->consumed.load() || grant_->expiry.hasExpired() || grant_->planId != p.id() ||
        grant_->digest != p.digest() || !p.validate())
        return denied();
    return success();
}
Status ChangeApproval::consume(const NetworkChangePlan &p) const {
    auto v = check(p);
    if (!v)
        return v;
    bool expected = false;
    if (!grant_->consumed.compare_exchange_strong(expected, true))
        return denied();
    return success();
}
} // namespace netraxis
