#include "MacPlatform.h"
#include "MacNative.h"
namespace netraxis {
FeatureState MacPlatform::featureState(PlatformFeature feature) const {
    if (feature == PlatformFeature::Neighbors)
        return {Availability::ReadOnly, Verification::Unverified,
                "Native ARP/NDP cache; macOS may redact hardware addresses under its privacy or entitlement "
                "policy."};
    if (feature == PlatformFeature::Events)
        return {Availability::ReadOnly, Verification::Unverified,
                "SystemConfiguration interface, service, resolver and location notifications."};
    if (feature == PlatformFeature::Firewall || feature == PlatformFeature::FirewallWrite)
        return {Availability::Unsupported, Verification::Unverified,
                "macOS Application Firewall has no supported general rule management API. PF is a separate "
                "privileged subsystem and is not managed by this adapter."};
    if (feature == PlatformFeature::Vpn)
        return {Availability::Unsupported, Verification::Unverified,
                "VPN management requires an implemented NetworkExtension provider, signing, the relevant "
                "entitlement and user approval. Tunnel interfaces alone do not identify VPN configuration."};
    if (feature == PlatformFeature::RouteWrite)
        return {Availability::Unsupported, Verification::Unverified,
                "This adapter does not change system routing sockets or persist routes through unsupported "
                "preference keys."};
    if (feature == PlatformFeature::AddressWrite || feature == PlatformFeature::ResolverWrite)
        return {Availability::RequiresElevation, Verification::Unverified,
                "Approved SystemConfiguration changes target a current Ethernet/Wi-Fi service UUID. Only "
                "existing manual IPv4 addresses and custom DNS overrides are supported."};
    if (feature == PlatformFeature::Secrets)
        return {Availability::Supported, Verification::Unverified,
                "Keychain stores opaque credential references. Locked items fail without automatic "
                "authentication prompts."};
    if (feature == PlatformFeature::WiFi)
        return {Availability::ReadOnly, Verification::Unverified,
                "CoreWLAN current-link observations; SSID/BSSID can be redacted by location and privacy "
                "permissions."};
    if (feature == PlatformFeature::Traffic)
        return {Availability::ReadOnly, Verification::Unverified,
                "64-bit native interface counters with reset-aware rates."};
    if (feature == PlatformFeature::Sockets || feature == PlatformFeature::Processes)
        return {Availability::ReadOnly, Verification::Unverified,
                "libproc reports permitted process sockets; privacy and process ownership can make this "
                "inventory partial."};
    if (feature == PlatformFeature::Resolvers || feature == PlatformFeature::Proxy)
        return {Availability::ReadOnly, Verification::Unverified,
                "Configured service DNS, dynamic resolver state and system proxy settings. PAC URLs are "
                "reported without execution."};
    if (feature == PlatformFeature::Routes)
        return {Availability::ReadOnly, Verification::Unverified,
                "Native routing table and SystemConfiguration network services."};
    if (feature == PlatformFeature::Interfaces || feature == PlatformFeature::Addresses)
        return {Availability::ReadOnly, Verification::Unverified,
                "Native getifaddrs and SystemConfiguration interface inventory."};
    return PortableNetworkPlatform::featureState(feature);
}
} // namespace netraxis
