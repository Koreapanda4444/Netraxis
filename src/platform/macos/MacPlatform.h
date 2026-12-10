#pragma once
#include "platform/base/PortableNetworkPlatform.h"
#include "platform/base/CounterTracker.h"
namespace netraxis {
class MacPlatform final: public PortableNetworkPlatform {
public:
    using PortableNetworkPlatform::PortableNetworkPlatform;
    Result<QVector<Observation<NetworkInterface>>> interfaces(const TaskContext &context) override;
    FeatureState featureState(PlatformFeature feature)const override;
};
}
