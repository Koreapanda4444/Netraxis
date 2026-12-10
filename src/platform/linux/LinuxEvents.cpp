#include "Netlink.h"
#include "platform/base/NativeWatcher.h"
#include <QSocketNotifier>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
namespace netraxis {
namespace {
class LinuxWatcher final : public NativeWatcher {
  public:
    ~LinuxWatcher() override { stop(); }
    Status start() override {
        if (fd_ >= 0)
            return success();
        fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
        if (fd_ < 0)
            return fail(errno);
        sockaddr_nl address{};
        address.nl_family = AF_NETLINK;
        address.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE |
                            RTMGRP_IPV6_ROUTE | RTMGRP_NEIGH;
        if (::bind(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)) < 0) {
            int error = errno;
            stop();
            return fail(error);
        }
        notifier_ = new QSocketNotifier(fd_, QSocketNotifier::Read, this);
        connect(notifier_, &QSocketNotifier::activated, this, [this] { read(); });
        state_ = {Availability::ReadOnly, Verification::Unverified,
                  "Subscribed to Linux rtnetlink link, address, route and neighbor groups."};
        return success();
    }
    void stop() override {
        if (notifier_) {
            notifier_->setEnabled(false);
            delete notifier_;
            notifier_ = nullptr;
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        state_ = {Availability::Unknown, Verification::Skipped,
                  "Native network change subscription stopped."};
    }

  private:
    Status fail(int code) {
        auto error = linuxError(code, "Subscribe to rtnetlink changes");
        state_ = {error.code == ErrorCode::PermissionDenied ? Availability::RequiresElevation
                                                            : Availability::Unsupported,
                  Verification::Failed, error.message};
        return Status::failure(error);
    }
    void read() {
        bool changed = false;
        for (int attempt = 0; attempt < 32; ++attempt) {
            QByteArray bytes(65536, Qt::Uninitialized);
            sockaddr_nl source{};
            iovec vector{bytes.data(), size_t(bytes.size())};
            msghdr message{};
            message.msg_name = &source;
            message.msg_namelen = sizeof(source);
            message.msg_iov = &vector;
            message.msg_iovlen = 1;
            auto count = ::recvmsg(fd_, &message, 0);
            if (count < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                if (errno == EINTR)
                    continue;
                state_.verification = Verification::Degraded;
                state_.reason = "Native event delivery was interrupted; a full refresh is required.";
                changed = true;
                break;
            }
            if (source.nl_pid != 0)
                continue;
            if (message.msg_flags & MSG_TRUNC) {
                state_.verification = Verification::Degraded;
                changed = true;
                continue;
            }
            bytes.resize(qsizetype(count));
            qsizetype offset = 0;
            while (offset + NLMSG_HDRLEN <= bytes.size()) {
                auto header = nativeValue<nlmsghdr>(bytes.mid(offset));
                if (!header || header->nlmsg_len < NLMSG_HDRLEN ||
                    header->nlmsg_len > bytes.size() - offset) {
                    state_.verification = Verification::Degraded;
                    changed = true;
                    break;
                }
                if (header->nlmsg_type == RTM_NEWLINK || header->nlmsg_type == RTM_DELLINK ||
                    header->nlmsg_type == RTM_NEWADDR || header->nlmsg_type == RTM_DELADDR ||
                    header->nlmsg_type == RTM_NEWROUTE || header->nlmsg_type == RTM_DELROUTE ||
                    header->nlmsg_type == RTM_NEWNEIGH || header->nlmsg_type == RTM_DELNEIGH ||
                    header->nlmsg_type == NLMSG_OVERRUN)
                    changed = true;
                offset += NLMSG_ALIGN(header->nlmsg_len);
            }
        }
        if (changed)
            emit networkChanged("Linux.rtnetlink.multicast");
    }
    int fd_ = -1;
    QSocketNotifier *notifier_ = nullptr;
};
} // namespace
std::unique_ptr<NativeWatcher> createLinuxWatcher() { return std::make_unique<LinuxWatcher>(); }
} // namespace netraxis
