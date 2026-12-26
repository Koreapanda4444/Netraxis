#pragma once
#include "ChangePreflight.h"
namespace netraxis {
struct ChangeVerification {
    bool matched = false;
    QJsonObject actual;
    QByteArray actualDigest;
    QVector<Evidence> evidence;
    std::optional<Error> error;
};
ChangeVerification verifyChangeState(const PreparedChangeStep &, const WorkspaceContext &, IChangeBackend &,
                                     const TaskContext &, bool restored = false);
Result<ManagedSettingReceipt> verifiedSettingReceipt(const PreparedChangeStep &, const ChangeVerification &);
} // namespace netraxis
