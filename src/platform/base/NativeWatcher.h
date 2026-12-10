#pragma once
#include "NetworkPlatform.h"
namespace netraxis {
class NativeWatcher : public QObject {
    Q_OBJECT
  public:
    using QObject::QObject;
    virtual Status start() = 0;
    virtual void stop() = 0;
    FeatureState state() const { return state_; }
  signals:
    void networkChanged(QString source);

  protected:
    FeatureState state_;
};
std::unique_ptr<NativeWatcher> createNativeWatcher();
} // namespace netraxis
