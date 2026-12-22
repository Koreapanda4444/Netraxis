#pragma once
#include "AdapterOperation.h"
namespace netraxis {
struct RouterHealth {
    FeatureState state;
    QDateTime checkedAt;
    QString detail;
    std::optional<AdapterOperationResult> lastOperation;
};
RouterHealth routerHealth(const AdapterOperationResult &operation);
} // namespace netraxis
