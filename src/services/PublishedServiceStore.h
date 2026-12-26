#pragma once
#include "PublicationPlan.h"
#include "storage/SqliteStore.h"
namespace netraxis {
enum class PublicationState { Preparing, Partial, Published, Closing, Closed, Uncertain };
struct ManagedSettingReceipt {
    PlannedSetting setting;
    QString nativeResourceId, adapterId, targetIdentity;
    QByteArray desiredDigest;
    Evidence verification;
    bool removed = false;
    Status validate() const;
    QJsonObject toJson() const;
    static Result<ManagedSettingReceipt> fromJson(const QJsonObject &);
};
struct PublishedService {
    ServicePublishIntent intent;
    ListeningService service;
    PublicationState state = PublicationState::Preparing;
    QDateTime createdAt, updatedAt;
    QVector<ManagedSettingReceipt> receipts;
};
class PublishedServiceStore final {
  public:
    explicit PublishedServiceStore(SqliteStore &store) : store_(store) {}
    Status create(const ServicePublishIntent &, const ListeningService &);
    Result<PublishedService> get(const QUuid &);
    Result<QVector<PublishedService>> list(const QUuid &workspace);
    Status append(const QUuid &publication, const ManagedSettingReceipt &);
    Status transition(const QUuid &, PublicationState);
    Status removed(const QUuid &publication, const QUuid &setting, const Evidence &);

  private:
    SqliteStore &store_;
};
QByteArray publicationDigest(const QJsonObject &);
} // namespace netraxis
