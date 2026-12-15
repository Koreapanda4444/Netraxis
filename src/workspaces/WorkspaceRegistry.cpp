#include "WorkspaceRegistry.h"
namespace netraxis {
Result<QVector<WorkspaceProfile>> WorkspaceRegistry::profiles() {
    auto records = repository_.workspaces();
    if (!records)
        return Result<QVector<WorkspaceProfile>>::failure(records.error());
    QVector<WorkspaceProfile> result;
    for (const auto &workspace : records.value()) {
        auto networks = repository_.rememberedNetworks(workspace.id);
        if (!networks)
            return Result<QVector<WorkspaceProfile>>::failure(networks.error());
        result.push_back({workspace, networks.value()});
    }
    return Result<QVector<WorkspaceProfile>>::success(result);
}
Result<NetworkWorkspace> WorkspaceRegistry::create(const QString &name, const QString &description,
                                                   WorkspacePolicy policy, bool enabled) {
    auto now = QDateTime::currentDateTimeUtc();
    NetworkWorkspace value{QUuid::createUuid(), name.trimmed(), now, description, enabled, policy, now};
    auto saved = repository_.save(value);
    return saved ? Result<NetworkWorkspace>::success(value)
                 : Result<NetworkWorkspace>::failure(saved.error());
}
Status WorkspaceRegistry::update(NetworkWorkspace workspace) {
    workspace.name = workspace.name.trimmed();
    workspace.updatedAt = QDateTime::currentDateTimeUtc();
    return repository_.save(workspace);
}
Status WorkspaceRegistry::remove(const QUuid &id) { return repository_.remove(EntityKind::Workspace, id); }
Status WorkspaceRegistry::remember(const QUuid &workspace, const NetworkFingerprint &fingerprint) {
    return repository_.rememberNetwork(workspace, fingerprint);
}
} // namespace netraxis
