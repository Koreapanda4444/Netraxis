#include "MacNative.h"
#include <QJsonDocument>
#include <cerrno>
namespace netraxis {
QString macString(CFStringRef value) {
    if (!value || CFGetTypeID(value) != CFStringGetTypeID())
        return {};
    const auto length = CFStringGetLength(value);
    QString result(length, Qt::Uninitialized);
    CFStringGetCharacters(value, CFRangeMake(0, length), reinterpret_cast<UniChar *>(result.data()));
    return result;
}
CFStringRef macCFString(const QString &value) {
    return CFStringCreateWithCharacters(kCFAllocatorDefault, reinterpret_cast<const UniChar *>(value.utf16()),
                                        value.size());
}
Error macError(const QString &operation, int code) {
    return {code == kSCStatusAccessError ? ErrorCode::PermissionDenied : ErrorCode::Network,
            operation + ": " + QString::fromUtf8(SCErrorString(code)), false, "macos_system_configuration"};
}
Error macPosixError(const QString &operation, int code) {
    return {code == EACCES || code == EPERM ? ErrorCode::PermissionDenied : ErrorCode::Network,
            operation + ": " + QString::fromLocal8Bit(strerror(code)), false, "macos_native"};
}
CFDictionaryRef macAsDictionary(CFTypeRef value) {
    return value && CFGetTypeID(value) == CFDictionaryGetTypeID() ? static_cast<CFDictionaryRef>(value)
                                                                  : nullptr;
}
CFArrayRef macAsArray(CFTypeRef value) {
    return value && CFGetTypeID(value) == CFArrayGetTypeID() ? static_cast<CFArrayRef>(value) : nullptr;
}
QStringList macStrings(CFTypeRef value) {
    QStringList result;
    auto array = macAsArray(value);
    if (array)
        for (CFIndex i = 0; i < CFArrayGetCount(array); ++i) {
            auto item = CFArrayGetValueAtIndex(array, i);
            if (item && CFGetTypeID(item) == CFStringGetTypeID())
                result.push_back(macString(static_cast<CFStringRef>(item)));
        }
    return result;
}
QJsonObject macDictionary(CFDictionaryRef value) {
    if (!value)
        return {};
    @autoreleasepool {
        NSError *error = nil;
        NSData *data = [NSJSONSerialization dataWithJSONObject:(__bridge NSDictionary *)value
                                                       options:0
                                                         error:&error];
        if (!data || error)
            return {};
        return QJsonDocument::fromJson(QByteArray(static_cast<const char *>(data.bytes), data.length))
            .object();
    }
}
} // namespace netraxis
