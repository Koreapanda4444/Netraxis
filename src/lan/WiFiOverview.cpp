#include "WiFiOverview.h"
namespace netraxis {
QString wifiBand(std::optional<quint32> frequency) {
    if (!frequency)
        return "Unreported";
    if (*frequency >= 2400 && *frequency <= 2500)
        return "2.4 GHz";
    if (*frequency >= 4900 && *frequency < 5925)
        return "5 GHz";
    if (*frequency >= 5925 && *frequency <= 7125)
        return "6 GHz";
    return "Other band";
}
QString wifiSignal(std::optional<int> signal) {
    return signal && *signal >= -200 && *signal <= 0 ? QString::number(*signal) + " dBm" : "Unreported";
}
WiFiOverview summarizeWiFi(const PlatformSnapshot &snapshot) {
    WiFiOverview result{{}, snapshot.wifi.state};
    if (!snapshot.wifi.observations) {
        if (snapshot.wifi.error)
            result.state.reason = snapshot.wifi.error->message;
        return result;
    }
    for (const auto &observation : *snapshot.wifi.observations) {
        if (result.links.size() >= 128)
            break;
        WiFiLink link;
        link.nativeInterfaceId = observation.value.nativeInterfaceId;
        link.interfaceName = link.nativeInterfaceId;
        link.association = observation.value;
        link.evidence = observation.evidence;
        link.state = {Availability::ReadOnly, Verification::Healthy, observation.value.limitation};
        if (snapshot.interfaces.observations)
            for (const auto &nic : *snapshot.interfaces.observations)
                if (nic.value.nativeId == link.nativeInterfaceId)
                    link.interfaceName = nic.value.name;
        if (!observation.evidence.validate() || observation.evidence.freshness() != Freshness::Fresh) {
            link.state = {Availability::Unknown, Verification::Unverified,
                          "The association observation is stale or invalid. Refresh the platform state."};
            link.association.connected.reset();
        } else if (observation.evidence.errorCode || !link.association.connected.has_value()) {
            link.state.verification = Verification::Degraded;
            if (link.state.reason.isEmpty())
                link.state.reason = "The operating system returned only part of the association.";
        }
        result.links.push_back(link);
    }
    return result;
}
} // namespace netraxis
