#include "RouterAdapter.h"
#include <QRegularExpression>
namespace netraxis {
namespace {
Error unsupported() {
    return {ErrorCode::Unsupported, "This adapter does not implement the requested operation.", false,
            "router_adapter"};
}
} // namespace
Status AdapterDescriptor::validate() const {
    static const QRegularExpression idPattern("^[a-z][a-z0-9._-]{0,63}$");
    if (!idPattern.match(id).hasMatch() || name.trimmed().isEmpty() || name.size() > 160 ||
        version.isEmpty() || version.size() > 64 || protocols.isEmpty() || protocols.size() > 16 ||
        priority < -100 || priority > 100)
        return Status::failure(
            {ErrorCode::InvalidInput, "Invalid router adapter descriptor.", false, "router_adapter"});
    for (const auto &protocol : protocols)
        if (!idPattern.match(protocol).hasMatch())
            return Status::failure({ErrorCode::InvalidInput, "Invalid router adapter protocol identifier.",
                                    false, "router_adapter"});
    return success();
}
Status RouterIdentity::validate(const QUuid &router) const {
    for (const auto &value : {manufacturer, model, operatingSystem, firmware, protocol})
        if (value.size() > 256)
            return Status::failure({ErrorCode::InvalidInput, "Router identity exceeds its field limit.",
                                    false, "router_adapter"});
    if (operatingSystemVersion.segmentCount() > 8 || stableDeviceId.size() > 512)
        return Status::failure(
            {ErrorCode::InvalidInput, "Invalid device OS version.", false, "router_adapter"});
    if (evidence) {
        auto valid = evidence->validate();
        if (!valid)
            return valid;
        if (evidence->subjectId != router || evidence->kind != EvidenceKind::DeviceReported)
            return Status::failure({ErrorCode::Conflict,
                                    "Router identity requires a report from the selected router.", false,
                                    "router_adapter"});
    } else if (!manufacturer.isEmpty() || !model.isEmpty() || !operatingSystem.isEmpty() ||
               !firmware.isEmpty() || !operatingSystemVersion.isNull() || !stableDeviceId.isEmpty())
        return Status::failure({ErrorCode::InvalidInput, "Unreported router identity must remain unverified.",
                                false, "router_adapter"});
    return success();
}
Status RouterProbeReport::validate(const QUuid &router) const {
    auto valid = identity.validate(router);
    if (!valid)
        return valid;
    if (!checkedAt.isValid() || capabilities.size() > 64 || metadata.size() > 64 || schemas.size() > 32 ||
        revision.isEmpty() || revision.size() > 128 || transportDetail.size() > 2048 || httpStatus < 0 ||
        httpStatus > 599 || (administrator && !authenticated))
        return Status::failure(
            {ErrorCode::InvalidInput, "The router probe report is invalid.", false, "router_probe"});
    if (!peerCertificateSha256.isEmpty() &&
        (peerCertificateSha256.size() != 64 ||
         QByteArray::fromHex(peerCertificateSha256).toHex() != peerCertificateSha256))
        return Status::failure(
            {ErrorCode::CorruptData, "The reported TLS identity is invalid.", false, "router_probe"});
    QSet<RouterCapabilityKind> kinds, metadataKinds;
    for (const auto &capability : capabilities) {
        valid = capability.validate(router);
        if (!valid)
            return valid;
        if (kinds.contains(capability.kind))
            return Status::failure(
                {ErrorCode::Conflict, "Duplicate router capability report.", false, "router_probe"});
        kinds.insert(capability.kind);
    }
    for (const auto &value : metadata) {
        valid = value.validate();
        if (!valid)
            return valid;
        if (!kinds.contains(value.kind) || metadataKinds.contains(value.kind))
            return Status::failure({ErrorCode::Conflict,
                                    "Capability prerequisites do not match the probe report.", false,
                                    "router_probe"});
        metadataKinds.insert(value.kind);
    }
    QSet<QString> schemaIds;
    for (const auto &schema : schemas) {
        valid = schema.validate();
        if (!valid)
            return valid;
        if (schemaIds.contains(schema.id) || !kinds.contains(schema.capability))
            return Status::failure({ErrorCode::Conflict,
                                    "Settings schemas do not match the reported capabilities.", false,
                                    "router_probe"});
        schemaIds.insert(schema.id);
    }
    return success();
}
Status validateRouterCall(const RouterCall &call) {
    auto valid = call.profile.validate();
    if (!valid)
        return valid;
    valid = call.permit.check(call.workspace);
    if (!valid)
        return valid;
    if (call.linkedWorkspace != call.workspace.workspaceId || call.linkedWorkspace.isNull() ||
        call.firmware.size() > 256)
        return Status::failure({ErrorCode::Conflict, "The router is not linked to the active workspace.",
                                false, "router_adapter"});
    auto address = IpAddress::parse(call.profile.endpoint.host());
    if (address && !call.permit.scope().contains(address.value()))
        return Status::failure({ErrorCode::Conflict,
                                "The router endpoint is outside the authorized LAN subnet.", false,
                                "router_adapter"});
    if (!address && (call.profile.endpoint.host().size() > 253 || call.profile.endpoint.host().contains('*')))
        return Status::failure(
            {ErrorCode::InvalidInput, "The registered router hostname is invalid.", false, "router_adapter"});
    return success();
}
Result<RouterIdentity> IRouterAdapter::identity(const RouterCall &, const TaskContext &) {
    return Result<RouterIdentity>::failure(unsupported());
}
Result<RouterSession> IRouterAdapter::authenticate(const RouterCall &, const SecretValue &,
                                                   const TaskContext &) {
    return Result<RouterSession>::failure(unsupported());
}
Result<QVector<QJsonObject>> IRouterAdapter::list(const RouterCall &, const QString &, const TaskContext &) {
    return Result<QVector<QJsonObject>>::failure(unsupported());
}
Result<QJsonObject> IRouterAdapter::read(const RouterCall &, const QString &, const TaskContext &) {
    return Result<QJsonObject>::failure(unsupported());
}
Result<QJsonObject> IRouterAdapter::write(const RouterCall &, const RouterWriteRequest &,
                                          const TaskContext &) {
    return Result<QJsonObject>::failure(unsupported());
}
Result<RouterProbeReport> IRouterAdapter::probe(const RouterCall &, const TaskContext &) {
    return Result<RouterProbeReport>::failure(unsupported());
}
} // namespace netraxis

namespace netraxis {
Status IRouterAdapter::logout(const RouterCall &, const RouterSession &, const TaskContext &) {
    return Status::failure(unsupported());
}
} // namespace netraxis
