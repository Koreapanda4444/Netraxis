#pragma once
#include "MacNative.h"
#include <sys/socket.h>
namespace netraxis {
QString macAddress(const sockaddr *address);
int macPrefix(const sockaddr *mask, int family);
} // namespace netraxis
