#pragma once
#include "changes/ChangeApproval.h"
class QWidget;
namespace netraxis {
Result<ChangeApproval> reviewNetworkChange(QWidget *, const NetworkChangePlan &, const PreflightReport &);
}
