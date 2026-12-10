#include "MacPlatform.h"
#include "MacNative.h"
namespace netraxis {
FeatureState MacPlatform::featureState(PlatformFeature feature)const{if(feature==PlatformFeature::Resolvers||feature==PlatformFeature::Proxy)return {Availability::ReadOnly,Verification::Unverified,"Configured service DNS, dynamic resolver state and system proxy settings. PAC URLs are reported without execution."};if(feature==PlatformFeature::Routes)return {Availability::ReadOnly,Verification::Unverified,"Native routing table and SystemConfiguration network services."};if(feature==PlatformFeature::Interfaces||feature==PlatformFeature::Addresses)return {Availability::ReadOnly,Verification::Unverified,"Native getifaddrs and SystemConfiguration interface inventory."};return PortableNetworkPlatform::featureState(feature);}
}
