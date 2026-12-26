#pragma once
#include "services/ServiceClosePlan.h"
namespace netraxis {
enum class ChangePurpose { Publish, Close };
struct ChangeTarget {
    QUuid deviceId;
    QString adapterId, identity, firmware;
    QByteArray profileRevision;
    quint64 sessionEpoch = 0;
    QByteArray pathRevision;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<ChangeTarget> fromJson(const QJsonObject &);
};
struct PreparedChangeStep {
    PlannedSetting setting;
    ChangeTarget target;
    QString nativeResourceId;
    QJsonObject before, after;
    QVector<Evidence> evidence;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<PreparedChangeStep> fromJson(const QJsonObject &);
};
class NetworkChangePlan final {
  public:
    NetworkChangePlan() = default;
    static Result<NetworkChangePlan> seal(const PublicationDraft &, ChangePurpose,
                                          const QVector<PreparedChangeStep> &);
    static Result<NetworkChangePlan> fromJson(const QJsonObject &);
    Status validate(bool requireFresh = true) const;
    QUuid id() const;
    QUuid publicationId() const;
    ChangePurpose purpose() const;
    WorkspaceContext context() const;
    QVector<PreparedChangeStep> steps() const;
    QDateTime expiresAt() const;
    QByteArray digest() const { return digest_; }
    QJsonObject toJson() const { return document_; }

  private:
    QJsonObject document_;
    QByteArray digest_;
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::NetworkChangePlan)
