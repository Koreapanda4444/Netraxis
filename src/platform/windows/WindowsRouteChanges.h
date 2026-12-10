#pragma once
#include "WindowsAddressDns.h"
namespace netraxis {
Result<PlatformChangeValue> windowsRouteConfiguration(WindowsPlatform &platform, const QString &id,
                                                      const TaskContext &context);
Status windowsApplyRoutes(WindowsPlatform &platform, const PlatformChange &change,
                          const PrivilegePermit &permit, const TaskContext &context);
} // namespace netraxis
