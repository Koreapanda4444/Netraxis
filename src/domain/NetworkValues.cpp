#include "NetworkValues.h"
#include <QRegularExpression>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::InvalidInput, "A valid numeric IP address, subnet or transport endpoint is required.",
            false, "network_value"};
}
} // namespace
Result<IpAddress> IpAddress::parse(const QString &text) {
    if (text.isEmpty() || text.size() > 256)
        return Result<IpAddress>::failure(invalid());
    for (auto c : text)
        if (c.isSpace() || c.isNull() || c.category() == QChar::Other_Control)
            return Result<IpAddress>::failure(invalid());
    QHostAddress value;
    if (!value.setAddress(text))
        return Result<IpAddress>::failure(invalid());
    if (value.protocol() == QAbstractSocket::IPv4Protocol) {
        static QRegularExpression decimal("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$");
        if (!decimal.match(text).hasMatch())
            return Result<IpAddress>::failure(invalid());
        quint32 bits = 0;
        for (const auto &part : text.split('.')) {
            bool ok = false;
            auto octet = part.toUInt(&ok);
            if (!ok || octet > 255 || (part.size() > 1 && part.startsWith('0')))
                return Result<IpAddress>::failure(invalid());
            bits = (bits << 8) | octet;
        }
        value.setAddress(bits);
    } else if (value.protocol() != QAbstractSocket::IPv6Protocol)
        return Result<IpAddress>::failure(invalid());
    return Result<IpAddress>::success(IpAddress(value));
}
Result<IpSubnet> IpSubnet::parse(const QString &cidr) {
    const auto parts = cidr.split('/');
    if (parts.size() != 2 || parts[0].contains('%'))
        return Result<IpSubnet>::failure(invalid());
    auto address = IpAddress::parse(parts[0]);
    bool ok = false;
    const auto prefix = parts[1].toInt(&ok);
    static QRegularExpression digits("^[0-9]{1,3}$");
    if (!address || !ok || !digits.match(parts[1]).hasMatch() || prefix < 0 ||
        prefix > address.value().bits())
        return Result<IpSubnet>::failure(invalid());
    auto network = address.value().native();
    if (address.value().isV4())
        network.setAddress(network.toIPv4Address() & (prefix == 0 ? 0 : 0xffffffffu << (32 - prefix)));
    else {
        auto bytes = network.toIPv6Address();
        for (int i = 0; i < 16; ++i) {
            int bits = qBound(0, prefix - i * 8, 8);
            bytes[i] = quint8(bytes[i] & (bits == 0 ? 0 : (0xffu << (8 - bits))));
        }
        network.setAddress(bytes);
    }
    return Result<IpSubnet>::success(IpSubnet(IpAddress::parse(network.toString()).value(), prefix));
}
Result<Endpoint> Endpoint::create(IpAddress address, quint32 port, Transport transport) {
    if (port < 1 || port > 65535 || (transport != Transport::Tcp && transport != Transport::Udp))
        return Result<Endpoint>::failure(invalid());
    return Result<Endpoint>::success({address, quint16(port), transport});
}
QString Endpoint::text() const {
    return (transport == Transport::Tcp ? "tcp://" : "udp://") +
           (address.isV4() ? address.text() : "[" + address.text() + "]") + ":" + QString::number(port);
}
} // namespace netraxis
