#pragma once
#include "domain/PlatformObservations.h"
#include <QElapsedTimer>
#include <QHash>
#include <QMutex>
namespace netraxis {
class CounterTracker final {
  public:
    CounterTracker() { clock_.start(); }
    InterfaceCounters sample(InterfaceCounters value) {
        QMutexLocker lock(&mutex_);
        const auto now = clock_.elapsed();
        const auto old = previous_.constFind(value.nativeInterfaceId);
        if (old != previous_.cend()) {
            const auto elapsed = now - old->at;
            value.resetDetected = value.receivedBytes < old->value.receivedBytes ||
                                  value.transmittedBytes < old->value.transmittedBytes ||
                                  value.receivedPackets < old->value.receivedPackets ||
                                  value.transmittedPackets < old->value.transmittedPackets;
            if (!value.resetDetected && elapsed > 0) {
                value.receiveBytesPerSecond =
                    double(value.receivedBytes - old->value.receivedBytes) * 1000.0 / double(elapsed);
                value.transmitBytesPerSecond =
                    double(value.transmittedBytes - old->value.transmittedBytes) * 1000.0 / double(elapsed);
            }
        }
        previous_.insert(value.nativeInterfaceId, {value, now});
        if (previous_.size() > 65536)
            previous_.clear();
        return value;
    }

  private:
    struct Previous {
        InterfaceCounters value;
        qint64 at;
    };
    QElapsedTimer clock_;
    QMutex mutex_;
    QHash<QString, Previous> previous_;
};
} // namespace netraxis
