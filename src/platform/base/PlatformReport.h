#pragma once
#include "PlatformCoordinator.h"
#include <QJsonObject>
namespace netraxis {
QJsonObject platformReport(const PlatformSnapshot &snapshot);
}
