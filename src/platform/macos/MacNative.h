#pragma once
#include "platform/base/NativeSupport.h"
#include <SystemConfiguration/SystemConfiguration.h>
#include <Foundation/Foundation.h>
#include <QJsonObject>
#include <utility>
namespace netraxis {
template <class T> class CFHandle final {
  public:
    explicit CFHandle(T value = nullptr) : value_(value) {}
    ~CFHandle() {
        if (value_)
            CFRelease(value_);
    }
    CFHandle(const CFHandle &) = delete;
    CFHandle &operator=(const CFHandle &) = delete;
    CFHandle(CFHandle &&other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    T get() const { return value_; }
    explicit operator bool() const { return value_ != nullptr; }

  private:
    T value_;
};
QString macString(CFStringRef value);
CFStringRef macCFString(const QString &value);
Error macError(const QString &operation, int code = SCError());
Error macPosixError(const QString &operation, int code);
QJsonObject macDictionary(CFDictionaryRef value);
CFDictionaryRef macAsDictionary(CFTypeRef value);
CFArrayRef macAsArray(CFTypeRef value);
QStringList macStrings(CFTypeRef value);
} // namespace netraxis
