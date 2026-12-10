#include "MacPlatform.h"
#include "MacNative.h"
namespace netraxis {
FeatureState MacPlatform::featureState(PlatformFeature feature)const{if(feature==PlatformFeature::Interfaces||feature==PlatformFeature::Addresses)return {Availability::ReadOnly,Verification::Unverified,"Native getifaddrs and SystemConfiguration interface inventory."};return PortableNetworkPlatform::featureState(feature);}
}
