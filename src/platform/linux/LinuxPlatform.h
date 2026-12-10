#pragma once
#include "platform/base/PortableNetworkPlatform.h"
namespace netraxis {
class LinuxPlatform final:public PortableNetworkPlatform {
public:
    explicit LinuxPlatform(PlatformDescriptor descriptor):PortableNetworkPlatform(std::move(descriptor)){}
    FeatureState featureState(PlatformFeature feature)const override;
    Result<QVector<Observation<NetworkInterface>>> interfaces(const TaskContext &context)override;
};
}
