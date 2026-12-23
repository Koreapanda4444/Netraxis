#pragma once
#include "SqliteStore.h"
namespace netraxis {
class Schema final {
  public:
    static constexpr int Version = 10;
    static Status migrate(SqliteStore &store);
};
} // namespace netraxis
