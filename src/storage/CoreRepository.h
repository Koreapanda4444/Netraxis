#pragma once
#include "SqliteStore.h"
#include "domain/DeviceModels.h"
#include "domain/Evidence.h"
#include "domain/WorkspaceFingerprint.h"
namespace netraxis {
enum class EntityKind { Workspace, Host, Interface, Router, Device };
class CoreRepository final {
  public:
    explicit CoreRepository(SqliteStore &store) : store_(store) {}
    Status save(const NetworkWorkspace &value);
    Result<QVector<NetworkWorkspace>> workspaces();
    Status rememberNetwork(const QUuid &workspace, const NetworkFingerprint &fingerprint);
    Result<QVector<NetworkFingerprint>> rememberedNetworks(const QUuid &workspace);
    Status forgetNetwork(const QUuid &workspace, const QByteArray &digest);
    Status save(const Host &value, const QUuid &workspace);
    Result<QVector<Host>> hosts(const QUuid &workspace);
    Status save(const NetworkInterface &value);
    Result<QVector<NetworkInterface>> interfaces(const QUuid &host);
    Status save(const RouterProfile &value);
    Result<QVector<RouterProfile>> routers(const QUuid &workspace);
    Status save(const LanDevice &value);
    Result<QVector<LanDevice>> devices(const QUuid &workspace);
    Status remove(EntityKind kind, const QUuid &id);
    Status append(const Observation<NetworkInterface> &value);
    Status transaction(const std::function<Status()> &work) { return store_.transaction(work); }

  private:
    Status put(const QString &table, const QString &parentColumn, const QUuid &id, const QUuid &parent,
               const QJsonObject &payload);
    Result<QVector<QJsonObject>> rows(const QString &table, const QString &parentColumn, const QUuid &parent);
    SqliteStore &store_;
};
} // namespace netraxis
