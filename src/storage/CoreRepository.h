#pragma once
#include "SqliteStore.h"
#include "domain/DeviceModels.h"
#include "domain/RouterPreferences.h"
#include "domain/RouterBinding.h"
#include "domain/RouterOperation.h"
#include "domain/RouterAccessPolicy.h"
#include "domain/Evidence.h"
#include "domain/WorkspaceFingerprint.h"
#include "domain/WorkspaceObservation.h"
#include "domain/LanModels.h"
#include "domain/LanSnapshot.h"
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
    Result<RouterPreferences> routerPreferences(const QUuid &router);
    Status saveRouterPreferences(const RouterPreferences &preferences);
    Result<std::optional<RouterIdentityBinding>> routerBinding(const QUuid &router);
    Status saveRouterBinding(const RouterIdentityBinding &binding);
    Status forgetRouterBinding(const QUuid &router);
    Result<RouterOperationRecord> prepareRouterOperation(const RouterOperationRecord &record);
    Result<std::optional<RouterOperationRecord>> routerOperation(const QUuid &id);
    Result<QVector<RouterOperationRecord>> unresolvedRouterOperations(const QUuid &router);
    Status finishRouterOperation(const QUuid &id, RouterOperationState state);
    Result<RouterAccessPolicy> routerAccessPolicy(const QUuid &router);
    Status saveRouterAccessPolicy(const QUuid &router, const RouterAccessPolicy &policy);
    Result<QVector<RouterProfile>> routers(const QUuid &workspace);
    Status save(const LanDevice &value);
    Result<QVector<LanDevice>> devices(const QUuid &workspace);
    Result<QVector<RouterProfile>> registeredRouters();
    Result<QVector<LanDevice>> registeredDevices();
    Status bindRouter(const QUuid &workspace, const QUuid &router, bool linked = true);
    Status bindDevice(const QUuid &workspace, const QUuid &device, bool linked = true);
    Result<QVector<QUuid>> linkedRouters(const QUuid &workspace);
    Result<QVector<QUuid>> linkedDevices(const QUuid &workspace);
    Result<QVector<LanDevice>> linkedDeviceProfiles(const QUuid &workspace);
    Result<QVector<LanDeviceRecord>> lanDevices(const QUuid &workspace);
    Result<LanDeviceRecord> observeDevice(LanDeviceObservation observation, const QUuid &preferred = {});
    Result<QVector<LanDeviceObservation>> deviceHistory(const QUuid &workspace, const QUuid &device,
                                                        int limit = 100);
    Result<DevicePreferences> devicePreferences(const QUuid &device);
    Status saveDevicePreferences(const DevicePreferences &value);
    Status append(const LanWorkspaceSnapshot &snapshot);
    Status append(const DeviceEchoObservation &observation);
    Status remove(EntityKind kind, const QUuid &id);
    Status append(const WorkspaceObservation &value);
    Result<QVector<WorkspaceObservation>> workspaceHistory(const QUuid &workspace, int limit = 100);
    Status append(const Observation<NetworkInterface> &value);
    Status transaction(const std::function<Status()> &work) { return store_.transaction(work); }

  private:
    Status put(const QString &table, const QString &parentColumn, const QUuid &id, const QUuid &parent,
               const QJsonObject &payload);
    Result<QVector<QJsonObject>> rows(const QString &table, const QString &parentColumn, const QUuid &parent);
    Status appendLanObservation(const QUuid &workspace, const QUuid &device, const QString &kind,
                                const QDateTime &at, const QJsonObject &payload);
    Status bind(const QString &table, const QString &column, const QUuid &workspace, const QUuid &entity,
                bool linked);
    Result<QVector<QUuid>> links(const QString &table, const QString &column, const QUuid &workspace);
    SqliteStore &store_;
};
} // namespace netraxis
