#include "HostModels.h"
#include "Identity.h"
namespace netraxis {
namespace {
Status invalid() {
    return Status::failure({ErrorCode::InvalidInput, "Invalid network entity.", false, "domain"});
}
} // namespace
Status NetworkWorkspace::validate() const {
    if (id.isNull() || !validName(name) || !createdAt.isValid() || description.size() > 2048 ||
        int(policy) < 0 || int(policy) > int(WorkspacePolicy::RecognizeWhenConfident) ||
        (updatedAt.isValid() && updatedAt < createdAt))
        return invalid();
    for (auto c : description)
        if (c.isNull() || (c.category() == QChar::Other_Control && c != '\n' && c != '\t'))
            return invalid();
    return success();
}
Status Host::validate() const {
    return !id.isNull() && validName(name) && !nativeId.isEmpty() && nativeId.size() <= 1024 &&
                   validName(platform)
               ? success()
               : invalid();
}
Status InterfaceAddress::validate() const {
    if (!address || prefix < 0 || prefix > address->bits() || int(origin) < 0 ||
        int(origin) > int(AddressOrigin::Slaac) ||
        (preferredUntil.isValid() && validUntil.isValid() && preferredUntil > validUntil))
        return invalid();
    return success();
}
Status NetworkInterface::validate() const {
    if (id.isNull() || hostId.isNull() || nativeId.isEmpty() || nativeId.size() > 1024 || !validName(name) ||
        int(kind) < 0 || int(kind) > int(InterfaceKind::Virtual) || (mtu && *mtu == 0) ||
        hardwareAddress.size() > 32)
        return invalid();
    for (const auto &address : addresses) {
        auto valid = address.validate();
        if (!valid)
            return valid;
    }
    return success();
}
Status Route::validate() const {
    if (id.isNull() || interfaceId.isNull() || !destination || nativeTable.size() > 256 ||
        (gateway && gateway->isV4() != destination->network().isV4()))
        return invalid();
    return success();
}
} // namespace netraxis
