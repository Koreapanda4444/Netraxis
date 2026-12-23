#pragma once
#include "lan/LanAccess.h"
#include "RouterCapabilities.h"
#include "CapabilityMetadata.h"
#include "RouterSettings.h"
#include "platform/base/CredentialStore.h"
#include <QJsonObject>
#include <QtPlugin>
namespace netraxis {
struct AdapterDescriptor {
    QString id, name, version;
    QStringList protocols;
    int priority = 0;
    Status validate() const;
};
struct RouterIdentity {
    QString manufacturer, model, operatingSystem, firmware, protocol;
    QVersionNumber operatingSystemVersion;
    std::optional<Evidence> evidence;
    QString stableDeviceId;
    Status validate(const QUuid &router) const;
};
struct RouterSession;
struct RouterAccessPolicy;
struct RouterCall {
    RouterProfile profile;
    WorkspaceContext workspace;
    LanPermit permit;
    QUuid linkedWorkspace;
    quint64 sessionEpoch = 0;
    QString firmware;
    QString principal;
    std::shared_ptr<const RouterSession> session;
    std::shared_ptr<const RouterAccessPolicy> access;
    QByteArray approvedPeerCertificateSha256;
};
struct RouterSession {
    QUuid id, routerId;
    QString principal;
    bool administrator = false;
    QDateTime expiresAt;
    std::shared_ptr<SecretValue> token;
    QStringList scopes;
    QByteArray environmentSignature, peerCertificateSha256;
    quint64 epoch = 0;
};
struct RouterWriteRequest {
    QString resource, schemaId;
    QJsonObject values;
    QUuid approvalId;
};
struct RouterProbeReport {
    RouterIdentity identity;
    QDateTime checkedAt;
    QVector<RouterCapability> capabilities;
    QVector<CapabilityMetadata> metadata;
    QVector<RouterSettingSchema> schemas;
    QString revision, transportDetail;
    int httpStatus = 0;
    QByteArray peerCertificateSha256;
    bool authenticated = false, administrator = false;
    Status validate(const QUuid &router) const;
};
Status validateRouterCall(const RouterCall &call);
// Optional preflight contract: unavailable built-in providers must reject login before vault or network
// access.
class IRouterAuthenticationContract {
  public:
    virtual ~IRouterAuthenticationContract() = default;
    virtual Status authenticationSupport(const RouterCall &) const = 0;
};
// Providers run outside the UI thread under their registry gate. They must honor cancellation,
// bound replies and use only documented operations against the explicitly configured endpoint.
// SecretValue remains caller-owned; authenticate must not persist plaintext credentials.
class IRouterAdapter {
  public:
    virtual ~IRouterAdapter() = default;
    virtual AdapterDescriptor descriptor() const = 0;
    virtual Result<RouterIdentity> identity(const RouterCall &, const TaskContext &);
    virtual Result<RouterSession> authenticate(const RouterCall &, const SecretValue &, const TaskContext &);
    virtual Result<QVector<QJsonObject>> list(const RouterCall &, const QString &resource,
                                              const TaskContext &);
    virtual Result<QJsonObject> read(const RouterCall &, const QString &resource, const TaskContext &);
    virtual Result<QJsonObject> write(const RouterCall &, const RouterWriteRequest &, const TaskContext &);
    virtual Result<RouterProbeReport> probe(const RouterCall &, const TaskContext &);
    virtual Status logout(const RouterCall &, const RouterSession &, const TaskContext &);
};
} // namespace netraxis
#define NetraxisRouterAdapterIID "io.netraxis.RouterAdapter/2.0"
Q_DECLARE_INTERFACE(netraxis::IRouterAdapter, NetraxisRouterAdapterIID)
