#pragma once
#include <QString>
namespace netraxis {
struct SystemInfo {
    QString os, kernel, architecture;
    static SystemInfo current();
};
} // namespace netraxis
