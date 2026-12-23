#pragma once
#include "SqliteStore.h"
namespace netraxis {
class Schema final {
  public:
    static constexpr int Version = 12;
    static Status migrate(SqliteStore &store);
};
} // namespace netraxis
