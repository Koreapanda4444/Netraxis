#include "MacPlatform.h"
#include "MacNative.h"
namespace netraxis {
FeatureState MacPlatform::featureState(PlatformFeature feature)const{return PortableNetworkPlatform::featureState(feature);}
}
