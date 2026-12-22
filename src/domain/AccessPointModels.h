#pragma once
#include "Evidence.h"
namespace netraxis {
enum class AccessPointRole { Unknown, Standalone, MeshController, MeshAgent };
struct AccessPointRecord {
    QUuid id, workspaceId, routerId;
    QByteArray bssid, ssid, parentBssid;
    QString manufacturer, model, firmware, meshId;
    AccessPointRole role = AccessPointRole::Unknown;
    Evidence evidence;
    Status validate() const;
};
QString accessPointRoleName(AccessPointRole role);
Status validateAccessPointTopology(const QVector<AccessPointRecord> &records, const QUuid &workspace);
} // namespace netraxis
