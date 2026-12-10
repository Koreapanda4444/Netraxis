#pragma once
#include "NetworkPlatform.h"
namespace netraxis {
BackendKind currentBackendKind();
Result<std::shared_ptr<INetworkPlatform>> createNetworkPlatform();
Result<std::shared_ptr<INetworkPlatform>> createNetworkPlatform(BackendKind requested);
} // namespace netraxis
