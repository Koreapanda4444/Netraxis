#include "MacPlatform.h"
#include "MacNative.h"
#include <CoreWLAN/CoreWLAN.h>
#include <net/if.h>
#include <cmath>
namespace netraxis {
Result<QVector<Observation<WiFiObservation>>> MacPlatform::wifi(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<WiFiObservation>>>::failure(ready.error());
    @autoreleasepool {
        NSArray<CWInterface *> *interfaces = [CWWiFiClient sharedWiFiClient].interfaces;
        if (!interfaces)
            return Result<QVector<Observation<WiFiObservation>>>::failure(
                {ErrorCode::Unsupported, "CoreWLAN did not expose any Wi-Fi interfaces in this session.",
                 false, "macos_wifi"});
        QVector<Observation<WiFiObservation>> result;
        for (CWInterface *nic in interfaces) {
            ready = context.check();
            if (!ready)
                return Result<QVector<Observation<WiFiObservation>>>::failure(ready.error());
            WiFiObservation value;
            auto name = QString::fromUtf8(nic.interfaceName.UTF8String);
            auto index = if_nametoindex(name.toUtf8().constData());
            if (!index)
                continue;
            value.nativeInterfaceId = QString::number(index);
            NSData *ssid = nic.ssidData;
            if (ssid.length <= 32)
                value.ssid = QByteArray(static_cast<const char *>(ssid.bytes), ssid.length);
            auto bssid = QString::fromUtf8(nic.bssid.UTF8String);
            bssid.remove(':');
            value.bssid = QByteArray::fromHex(bssid.toLatin1());
            std::optional<ErrorCode> partial;
            if (!value.ssid.isEmpty() || value.bssid.size() == 6) {
                value.connected = true;
                auto signal = nic.rssiValue;
                if (signal >= -200 && signal < 0)
                    value.signalDbm = int(signal);
                CWChannel *channel = nic.wlanChannel;
                if (channel) {
                    value.channel = quint32(channel.channelNumber);
                    if (channel.channelBand == kCWChannelBand2GHz && *value.channel <= 14)
                        value.frequencyMHz = *value.channel == 14 ? 2484 : 2407 + 5 * *value.channel;
                    else if (channel.channelBand == kCWChannelBand5GHz)
                        value.frequencyMHz = 5000 + 5 * *value.channel;
                }
                auto rate = nic.transmitRate;
                if (std::isfinite(rate) && rate > 0 && rate < 1000000)
                    value.transmitBitsPerSecond = quint64(rate * 1000000.0);
            } else if (nic.powerOn) {
                value.connected.reset();
                value.limitation = "Association identity is unavailable: this interface may be unassociated, "
                                   "or macOS location/privacy policy may redact SSID and BSSID. No location "
                                   "access is requested automatically.";
                partial = ErrorCode::Unsupported;
            }
            result.push_back(nativeObservation(value, descriptor(), "wifi/" + value.nativeInterfaceId,
                                               "macOS.CoreWLAN", partial));
        }
        return Result<QVector<Observation<WiFiObservation>>>::success(result);
    }
}
} // namespace netraxis
