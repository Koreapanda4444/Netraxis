#include "MacNative.h"
#include "platform/base/NativeWatcher.h"
#include <dispatch/dispatch.h>
#include <atomic>
namespace netraxis {
namespace {
class MacWatcher final : public NativeWatcher {
  public:
    ~MacWatcher() override { stop(); }
    Status start() override {
        stop();
        SCDynamicStoreContext context{};
        context.info = this;
        store_ =
            SCDynamicStoreCreate(nullptr, CFSTR("Netraxis network events"), &MacWatcher::changed, &context);
        if (!store_)
            return fail("Create network notification store");
        const void *patterns[] = {CFSTR("State:/Network/Global/.*"), CFSTR("State:/Network/Interface/.*"),
                                  CFSTR("State:/Network/Service/.*"), CFSTR("Setup:/Network/.*")};
        CFHandle<CFArrayRef> keys(CFArrayCreate(nullptr, patterns, 4, &kCFTypeArrayCallBacks));
        if (!SCDynamicStoreSetNotificationKeys(store_, nullptr, keys.get()))
            return fail("Subscribe to network changes");
        queue_ = dispatch_queue_create("io.netraxis.network-events", DISPATCH_QUEUE_SERIAL);
        if (!queue_ || !SCDynamicStoreSetDispatchQueue(store_, queue_))
            return fail("Schedule network changes");
        active_.store(true);
        state_ = {Availability::ReadOnly, Verification::Healthy,
                  "SystemConfiguration network change notifications are active."};
        return success();
    }
    void stop() override {
        active_.store(false);
        generation_.fetch_add(1);
        if (store_)
            SCDynamicStoreSetDispatchQueue(store_, nullptr);
        if (queue_)
            dispatch_sync(queue_, ^{
                          });
        if (store_) {
            CFRelease(store_);
            store_ = nullptr;
        }
        queue_ = nullptr;
        state_ = {Availability::ReadOnly, Verification::Unverified,
                  "Network change notifications are stopped."};
    }

  private:
    Status fail(const QString &operation) {
        auto error = macError(operation);
        stop();
        state_ = {Availability::ReadOnly, Verification::Failed, error.message};
        return Status::failure(error);
    }
    static void changed(SCDynamicStoreRef, CFArrayRef, void *info) {
        auto self = static_cast<MacWatcher *>(info);
        if (!self->active_.load())
            return;
        auto generation = self->generation_.load();
        QMetaObject::invokeMethod(
            self,
            [self, generation] {
                if (self->active_.load() && self->generation_.load() == generation)
                    emit self->networkChanged("macOS.SystemConfiguration");
            },
            Qt::QueuedConnection);
    }
    SCDynamicStoreRef store_ = nullptr;
    dispatch_queue_t queue_ = nullptr;
    std::atomic_bool active_{false};
    std::atomic<quint64> generation_{0};
};
} // namespace
std::unique_ptr<NativeWatcher> createMacWatcher() { return std::make_unique<MacWatcher>(); }
} // namespace netraxis
