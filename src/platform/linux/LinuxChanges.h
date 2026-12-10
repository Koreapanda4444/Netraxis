#pragma once
#include "LinuxPlatform.h"
#include "LinuxAddresses.h"
namespace netraxis {
Result<PlatformChangeValue> linuxKernelConfiguration(LinuxPlatform &platform, PlatformFeature feature,
                                                     const QString &id, const TaskContext &context);
Status linuxApplyKernel(LinuxPlatform &platform, const PlatformChange &change, const PrivilegePermit &permit,
                        const TaskContext &context);
} // namespace netraxis
