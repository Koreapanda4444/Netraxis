#pragma once
#include "domain/WorkspaceFingerprint.h"
namespace netraxis {
struct FingerprintScore {
    int score = 0, matchedKinds = 0;
    bool strongAnchor = false, conflict = false, automaticEligible = false;
    QStringList reasons;
};
class FingerprintScoring final {
  public:
    static FingerprintScore compare(const NetworkFingerprint &saved, const NetworkFingerprint &current,
                                    const QDateTime &now = QDateTime::currentDateTimeUtc());
};
} // namespace netraxis
