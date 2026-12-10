#pragma once
#include "core/Result.h"
#include <QHostAddress>
namespace netraxis {
class IpAddress final {
  public:
    static Result<IpAddress> parse(const QString &text);
    bool isV4() const {
        return value_.protocol() == QAbstractSocket::IPv4Protocol;
    }
    int bits() const {
        return isV4() ? 32 : 128;
    }
    QString text() const {
        return value_.toString();
    }
    const QHostAddress &native() const {
        return value_;
    }
    bool operator==(const IpAddress &other) const {
        return value_ == other.value_;
    }

  private:
    explicit IpAddress(QHostAddress value) : value_(value) {}
    QHostAddress value_;
};
class IpSubnet final {
  public:
    static Result<IpSubnet> parse(const QString &cidr);
    bool contains(const IpAddress &address) const {
        return address.isV4() == network_.isV4() && address.native().isInSubnet(network_.native(), prefix_);
    }
    QString text() const {
        return network_.text() + "/" + QString::number(prefix_);
    }
    const IpAddress &network() const {
        return network_;
    }
    int prefix() const {
        return prefix_;
    }

  private:
    IpSubnet(IpAddress network, int prefix) : network_(network), prefix_(prefix) {}
    IpAddress network_;
    int prefix_;
};
enum class Transport { Tcp, Udp };
struct Endpoint {
    IpAddress address;
    quint16 port;
    Transport transport;
    static Result<Endpoint> create(IpAddress address, quint32 port, Transport transport);
    QString text() const;
};
} // namespace netraxis
