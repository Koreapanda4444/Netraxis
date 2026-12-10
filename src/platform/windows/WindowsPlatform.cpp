#include "WindowsNative.h"
#include "WindowsPlatform.h"
namespace netraxis {
FeatureState WindowsPlatform::featureState(PlatformFeature feature)const{
    if(feature==PlatformFeature::Interfaces)return {Availability::ReadOnly,Verification::Unverified,"Available through Windows IP Helper."};
    if(feature==PlatformFeature::Addresses)return {Availability::Unsupported,Verification::Unverified,"Native address collection is unavailable in this build."};
    return PortableNetworkPlatform::featureState(feature);
}
Result<QVector<Observation<NetworkInterface>>> WindowsPlatform::interfaces(const TaskContext &context){
    auto buffer=windowsAdapters(context);if(!buffer)return Result<QVector<Observation<NetworkInterface>>>::failure(buffer.error());QVector<Observation<NetworkInterface>> result;
    for(auto *adapter=reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.value().data());adapter;adapter=adapter->Next){
        auto ready=context.check();if(!ready)return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());NativeInterfaceRecord raw;
        raw.nativeId=windowsNativeId(*adapter);raw.name=QString::fromWCharArray(adapter->FriendlyName?adapter->FriendlyName:L"");if(raw.name.isEmpty())raw.name=QString::fromLatin1(adapter->AdapterName);
        raw.kind=windowsKind(adapter->IfType);raw.running=adapter->OperStatus==IfOperStatusUp;raw.mtu=adapter->Mtu;
        raw.hardwareAddress=QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(adapter->PhysicalAddress),int(adapter->PhysicalAddressLength)).toHex());raw.source="Windows.GetAdaptersAddresses";
        auto normalized=NativeNormalization::normalizeInterface(raw,descriptor(),QDateTime::currentDateTimeUtc());if(!normalized)return Result<QVector<Observation<NetworkInterface>>>::failure(normalized.error());result.push_back(std::move(normalized.value().observation));
    }return Result<QVector<Observation<NetworkInterface>>>::success(result);
}
}
