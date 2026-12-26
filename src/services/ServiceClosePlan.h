#pragma once
#include "PublishedServiceStore.h"
namespace netraxis {
struct ManagedResourceObservation {
    QUuid deviceId;
    QString nativeResourceId, targetIdentity;
    QByteArray actualDigest;
    bool exists = false;
    Evidence evidence;
    Status validate() const;
};
PublicationDraft planServiceClose(const PublishedService &, const WorkspaceContext &,
                                  const QVector<ManagedResourceObservation> &);
} // namespace netraxis
