#include "AccessPointModels.h"
#include "LanModels.h"
#include <QHash>
#include <QSet>
namespace netraxis {
namespace {
Status fail(ErrorCode code, const QString &message, const QString &context) {
    return Status::failure({code, message, false, context});
}
} // namespace

QString accessPointRoleName(AccessPointRole role) {
    switch (role) {
    case AccessPointRole::Standalone:
        return "Standalone (reported)";
    case AccessPointRole::MeshController:
        return "Mesh controller (reported)";
    case AccessPointRole::MeshAgent:
        return "Mesh agent (reported)";
    case AccessPointRole::Unknown:
        return "Unverified";
    }
    return "Unverified";
}
Status AccessPointRecord::validate() const {
    if (id.isNull() || workspaceId.isNull() || bssid.size() != 6 || !usableHardwareAddress(bssid) ||
        ssid.size() > 32 || manufacturer.size() > 256 || model.size() > 256 || firmware.size() > 256 ||
        meshId.size() > 256 || int(role) < 0 || int(role) > int(AccessPointRole::MeshAgent) ||
        (!parentBssid.isEmpty() &&
         (parentBssid.size() != 6 || !usableHardwareAddress(parentBssid) || parentBssid == bssid)))
        return fail(ErrorCode::InvalidInput, "Invalid access point identity or topology.", "access_point");
    auto valid = evidence.validate();
    if (!valid)
        return valid;
    if (evidence.kind != EvidenceKind::Observed && evidence.kind != EvidenceKind::DeviceReported)
        return fail(ErrorCode::InvalidInput,
                    "Access point facts require observed or device-reported evidence.", "access_point");
    if ((role != AccessPointRole::Unknown || !meshId.isEmpty() || !parentBssid.isEmpty() ||
         !manufacturer.isEmpty() || !model.isEmpty() || !firmware.isEmpty()) &&
        (routerId.isNull() || evidence.subjectId != routerId ||
         evidence.kind != EvidenceKind::DeviceReported))
        return fail(ErrorCode::InvalidInput, "AP identity and mesh roles require an explicit router report.",
                    "access_point");
    if ((role == AccessPointRole::MeshAgent || role == AccessPointRole::MeshController) && meshId.isEmpty())
        return fail(ErrorCode::InvalidInput, "A reported mesh role needs a mesh identifier.", "access_point");
    if (!parentBssid.isEmpty() && role != AccessPointRole::MeshAgent)
        return fail(ErrorCode::InvalidInput, "Only a reported mesh agent can name an upstream AP.",
                    "access_point");
    return success();
}
Status validateAccessPointTopology(const QVector<AccessPointRecord> &records, const QUuid &workspace) {
    if (workspace.isNull() || records.size() > 256)
        return fail(ErrorCode::InvalidInput, "The AP inventory is missing a workspace or exceeds its limit.",
                    "access_point");
    QHash<QByteArray, const AccessPointRecord *> nodes;
    for (const auto &record : records) {
        auto valid = record.validate();
        if (!valid)
            return valid;
        if (record.workspaceId != workspace || nodes.contains(record.bssid))
            return fail(ErrorCode::Conflict, "Duplicate AP identity or another workspace's topology.",
                        "access_point");
        nodes.insert(record.bssid, &record);
    }
    for (const auto &record : records) {
        QSet<QByteArray> visited;
        auto current = &record;
        while (!current->parentBssid.isEmpty()) {
            if (visited.contains(current->bssid))
                return fail(ErrorCode::Conflict, "The reported AP topology contains a cycle.",
                            "access_point");
            visited.insert(current->bssid);
            auto parent = nodes.value(current->parentBssid, nullptr);
            // An upstream node may be absent from a partial inventory; retain the explicit report.
            if (!parent)
                break;
            if (parent->meshId != current->meshId || parent->meshId.isEmpty() ||
                (parent->role != AccessPointRole::MeshAgent &&
                 parent->role != AccessPointRole::MeshController))
                return fail(ErrorCode::Conflict, "An upstream AP belongs to a different reported mesh.",
                            "access_point");
            current = parent;
        }
    }
    return success();
}
} // namespace netraxis
