#include "RouterRegistry.h"
#include <QSet>
namespace netraxis {
Status RouterRegistry::enroll(const RouterProfile &profile, const RouterPreferences &preferences,
                              const QVector<QUuid> &workspaces, const RouterAccessPolicy *policy) {
    auto valid = policy ? policy->validate() : success();
    if (!valid)
        return valid;
    valid = profile.validate();
    if (!valid)
        return valid;
    valid = preferences.validate();
    if (!valid)
        return valid;
    if (preferences.routerId != profile.id || workspaces.isEmpty() || workspaces.size() > 256 ||
        !workspaces.contains(profile.workspaceId))
        return Status::failure({ErrorCode::InvalidInput,
                                "Link the router to its owning workspace and at least one valid workspace.",
                                false, "router_registry"});
    auto available = repository_.workspaces();
    if (!available)
        return Status::failure(available.error());
    QSet<QUuid> ids;
    for (const auto &workspace : available.value())
        ids.insert(workspace.id);
    for (const auto &workspace : workspaces)
        if (!ids.contains(workspace))
            return Status::failure(
                {ErrorCode::Conflict, "A selected workspace no longer exists.", false, "router_registry"});
    auto registered = repository_.registeredRouters();
    if (!registered)
        return Status::failure(registered.error());
    bool existing = false;
    for (const auto &candidate : registered.value()) {
        if (candidate.id == profile.id) {
            existing = true;
            if (candidate.workspaceId != profile.workspaceId)
                return Status::failure({ErrorCode::Conflict,
                                        "Moving router ownership requires a separate transfer.", false,
                                        "router_registry"});
            continue;
        }
        for (const auto &workspace : workspaces) {
            auto links = repository_.linkedRouters(workspace);
            if (!links)
                return Status::failure(links.error());
            if (links.value().contains(candidate.id) && candidate.endpoint == profile.endpoint)
                return Status::failure({ErrorCode::Conflict,
                                        "This endpoint is already enrolled in a selected workspace. Link the "
                                        "existing profile instead.",
                                        false, "router_registry"});
        }
    }
    if (!existing && registered.value().size() >= 256)
        return Status::failure({ErrorCode::InvalidInput, "The registered router limit has been reached.",
                                false, "router_registry"});
    return repository_.transaction([&]() -> Status {
        auto saved = repository_.save(profile);
        if (!saved)
            return saved;
        saved = repository_.saveRouterPreferences(preferences);
        if (!saved)
            return saved;
        if (policy) {
            saved = repository_.saveRouterAccessPolicy(profile.id, *policy);
            if (!saved)
                return saved;
        }
        for (const auto &workspace : available.value()) {
            saved = repository_.bindRouter(workspace.id, profile.id, workspaces.contains(workspace.id));
            if (!saved)
                return saved;
        }
        return success();
    });
}
Result<QVector<RouterProfile>> RouterRegistry::profiles(const QUuid &workspace) {
    auto links = repository_.linkedRouters(workspace);
    if (!links)
        return Result<QVector<RouterProfile>>::failure(links.error());
    auto registered = repository_.registeredRouters();
    if (!registered)
        return registered;
    QVector<RouterProfile> result;
    for (const auto &profile : registered.value())
        if (links.value().contains(profile.id))
            result.push_back(profile);
    return Result<QVector<RouterProfile>>::success(result);
}
} // namespace netraxis
