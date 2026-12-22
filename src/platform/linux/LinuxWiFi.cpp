#include "LinuxPlatform.h"
#include "Netlink.h"
#include "platform/base/NativeSupport.h"
#include <linux/genetlink.h>
#include <linux/nl80211.h>
namespace netraxis {
namespace {
Result<quint16> wirelessFamily(const TaskContext &context) {
    genlmsghdr header{};
    header.cmd = CTRL_CMD_GETFAMILY;
    header.version = 1;
    auto replies = Netlink::request(
        NETLINK_GENERIC, GENL_ID_CTRL, 0,
        nativeBytes(header) + netlinkAttribute(CTRL_ATTR_FAMILY_NAME, QByteArray("nl80211\0", 8)), context);
    if (!replies)
        return Result<quint16>::failure(replies.error());
    for (const auto &reply : replies.value()) {
        auto attrs = netlinkAttributes(reply.payload.mid(GENL_HDRLEN));
        if (!attrs)
            return Result<quint16>::failure(attrs.error());
        auto family = nativeValue<quint16>(netlinkAttributeValue(attrs.value(), CTRL_ATTR_FAMILY_ID));
        if (family)
            return Result<quint16>::success(*family);
    }
    return Result<quint16>::failure(
        {ErrorCode::Unsupported, "The nl80211 kernel family is unavailable.", false, "linux_wifi"});
}
Result<QVector<NetlinkMessage>> wirelessDump(quint16 family, quint8 command, quint32 index,
                                             const TaskContext &context) {
    genlmsghdr header{};
    header.cmd = command;
    header.version = 1;
    auto payload = nativeBytes(header);
    if (index)
        payload += netlinkAttribute(NL80211_ATTR_IFINDEX, nativeBytes(index));
    return Netlink::request(NETLINK_GENERIC, family, NLM_F_DUMP, payload, context);
}
std::optional<quint64> bitrate(const QByteArray &value) {
    auto attrs = netlinkAttributes(value);
    if (!attrs)
        return {};
    auto bits = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), NL80211_RATE_INFO_BITRATE32));
    if (bits)
        return quint64(*bits) * 100000;
    auto small = nativeValue<quint16>(netlinkAttributeValue(attrs.value(), NL80211_RATE_INFO_BITRATE));
    if (small)
        return quint64(*small) * 100000;
    return {};
}
QByteArray ssidFromElements(const QByteArray &elements) {
    qsizetype offset = 0;
    while (offset + 2 <= elements.size()) {
        auto kind = quint8(elements[offset]), length = quint8(elements[offset + 1]);
        offset += 2;
        if (offset + length > elements.size())
            return {};
        if (kind == 0 && length <= 32)
            return elements.mid(offset, length);
        offset += length;
    }
    return {};
}
} // namespace
Result<QVector<Observation<WiFiObservation>>> LinuxPlatform::wifi(const TaskContext &context) {
    auto family = wirelessFamily(context);
    if (!family)
        return Result<QVector<Observation<WiFiObservation>>>::failure(family.error());
    auto interfaces = wirelessDump(family.value(), NL80211_CMD_GET_INTERFACE, 0, context);
    if (!interfaces)
        return Result<QVector<Observation<WiFiObservation>>>::failure(interfaces.error());
    QVector<Observation<WiFiObservation>> result;
    for (const auto &message : interfaces.value()) {
        auto attrs = netlinkAttributes(message.payload.mid(GENL_HDRLEN));
        if (!attrs)
            return Result<QVector<Observation<WiFiObservation>>>::failure(attrs.error());
        auto index = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), NL80211_ATTR_IFINDEX));
        if (!index)
            continue;
        WiFiObservation value;
        value.nativeInterfaceId = QString::number(*index);
        std::optional<ErrorCode> partial;
        auto frequency = nativeValue<quint32>(netlinkAttributeValue(attrs.value(), NL80211_ATTR_WIPHY_FREQ));
        if (frequency) {
            value.frequencyMHz = *frequency;
            if (*frequency == 2484)
                value.channel = 14;
            else if (*frequency >= 2412 && *frequency <= 2472)
                value.channel = (*frequency - 2407) / 5;
            else if (*frequency >= 5000 && *frequency < 5925)
                value.channel = (*frequency - 5000) / 5;
            else if (*frequency >= 5955 && *frequency <= 7115)
                value.channel = (*frequency - 5950) / 5;
        }
        auto scan = wirelessDump(family.value(), NL80211_CMD_GET_SCAN, *index, context);
        if (scan) {
            for (const auto &bssMessage : scan.value()) {
                auto top = netlinkAttributes(bssMessage.payload.mid(GENL_HDRLEN));
                if (!top)
                    continue;
                auto bss = netlinkAttributes(netlinkAttributeValue(top.value(), NL80211_ATTR_BSS));
                if (!bss)
                    continue;
                auto status = nativeValue<quint32>(netlinkAttributeValue(bss.value(), NL80211_BSS_STATUS));
                if (!status ||
                    (*status != NL80211_BSS_STATUS_ASSOCIATED && *status != NL80211_BSS_STATUS_IBSS_JOINED))
                    continue;
                value.connected = true;
                value.bssid = netlinkAttributeValue(bss.value(), NL80211_BSS_BSSID);
                auto signal = nativeValue<qint32>(netlinkAttributeValue(bss.value(), NL80211_BSS_SIGNAL_MBM));
                if (signal)
                    value.signalDbm = *signal / 100;
                value.ssid =
                    ssidFromElements(netlinkAttributeValue(bss.value(), NL80211_BSS_INFORMATION_ELEMENTS));
                break;
            }
        } else {
            partial = scan.error().code;
            value.connected.reset();
        }
        auto stations = wirelessDump(family.value(), NL80211_CMD_GET_STATION, *index, context);
        if (stations) {
            for (const auto &station : stations.value()) {
                auto top = netlinkAttributes(station.payload.mid(GENL_HDRLEN));
                if (!top)
                    continue;
                auto peer = netlinkAttributeValue(top.value(), NL80211_ATTR_MAC);
                if (!value.bssid.isEmpty() && peer != value.bssid)
                    continue;
                auto info = netlinkAttributes(netlinkAttributeValue(top.value(), NL80211_ATTR_STA_INFO));
                if (!info)
                    continue;
                auto signal =
                    nativeValue<qint8>(netlinkAttributeValue(info.value(), NL80211_STA_INFO_SIGNAL));
                if (signal)
                    value.signalDbm = *signal;
                value.transmitBitsPerSecond =
                    bitrate(netlinkAttributeValue(info.value(), NL80211_STA_INFO_TX_BITRATE));
                value.receiveBitsPerSecond =
                    bitrate(netlinkAttributeValue(info.value(), NL80211_STA_INFO_RX_BITRATE));
                break;
            }
        } else if (value.connected.value_or(false))
            partial = stations.error().code;
        result.push_back(nativeObservation(value, descriptor(), "wifi/" + value.nativeInterfaceId,
                                           "Linux.nl80211", partial));
    }
    return Result<QVector<Observation<WiFiObservation>>>::success(result);
}
} // namespace netraxis
