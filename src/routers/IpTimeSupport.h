#pragma once
#include "RouterAdapter.h"
namespace netraxis {
enum class IpTimeFeature { Authentication, WanLan, DhcpLeases, MappingInventory, MappingChanges };
QString ipTimeFeatureName(IpTimeFeature);
struct IpTimeModelHint {
    QString model, firmware;
    Status validate() const;
};
// A label entered by an operator is never a device fingerprint or an API authorization.
struct IpTimeFingerprint {
    QUuid routerId;
    QString model, firmware, apiRevision;
    Evidence evidence;
    Status validate() const;
};
struct IpTimeModelContract {
    QString model, firmware, apiRevision;
    QUrl documentation;
    QDateTime testedAt;
    QByteArray evidenceDigest;
    QSet<IpTimeFeature> features;
    Status validate() const;
};
struct IpTimeSupportDecision {
    FeatureState state;
    QString model, firmware, apiRevision, proof;
    QDateTime testedAt;
    bool supports(IpTimeFeature) const { return false; }
};
class IpTimeSupportCatalog final {
  public:
    static const QVector<IpTimeModelContract> &verifiedContracts();
    IpTimeSupportDecision lookup(const IpTimeModelHint &) const;
    IpTimeSupportDecision identify(const IpTimeFingerprint &) const;
    static Error unavailable();
};
class IpTimeAdapter final : public IRouterAdapter, public IRouterAuthenticationContract {
  public:
    AdapterDescriptor descriptor() const override;
    Status authenticationSupport(const RouterCall &) const override {
        return Status::failure(IpTimeSupportCatalog::unavailable());
    }
    Result<RouterIdentity> identity(const RouterCall &, const TaskContext &) override;
    Result<RouterSession> authenticate(const RouterCall &, const SecretValue &, const TaskContext &) override;
    Result<QJsonObject> read(const RouterCall &, const QString &, const TaskContext &) override;
    Result<QVector<QJsonObject>> list(const RouterCall &, const QString &, const TaskContext &) override;
    Result<QJsonObject> write(const RouterCall &, const RouterWriteRequest &, const TaskContext &) override;
    Result<RouterProbeReport> probe(const RouterCall &, const TaskContext &) override;
};
} // namespace netraxis
