#pragma once
#include "platform/base/PortableNetworkPlatform.h"
#include "platform/base/CounterTracker.h"
namespace netraxis {
class MacPlatform final: public PortableNetworkPlatform {
public:
    using PortableNetworkPlatform::PortableNetworkPlatform;
    FeatureState featureState(PlatformFeature feature)const override;
};
}
