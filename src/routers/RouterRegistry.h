#pragma once
#include "storage/CoreRepository.h"
namespace netraxis {
class RouterRegistry final {
  public:
    explicit RouterRegistry(CoreRepository &repository) : repository_(repository) {}
    Status enroll(const RouterProfile &profile, const RouterPreferences &preferences,
                  const QVector<QUuid> &workspaces, const RouterAccessPolicy *policy = nullptr);
    Result<QVector<RouterProfile>> profiles(const QUuid &workspace);

  private:
    CoreRepository &repository_;
};
} // namespace netraxis
