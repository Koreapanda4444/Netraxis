#include "PortableNetworkPlatform.h"
#include <QNetworkInterface>
#include <QRegularExpression>
namespace netraxis {
namespace {
Error unsupported(){return {ErrorCode::Unsupported,"This native provider is not implemented in this build.",false,"platform"};}
QUuid identity(const QString &key){return QUuid::createUuidV5(QUuid("69ddc6df-fb83-4dc6-a1a8-ecb382791214"),key.toUtf8());}
InterfaceKind kind(QNetworkInterface::InterfaceType type){switch(type){case QNetworkInterface::Ethernet:return InterfaceKind::Ethernet;case QNetworkInterface::Wifi:return InterfaceKind::Wireless;case QNetworkInterface::Loopback:return InterfaceKind::Loopback;case QNetworkInterface::Virtual:return InterfaceKind::Virtual;case QNetworkInterface::Ppp:return InterfaceKind::Tunnel;default:return InterfaceKind::Unknown;}}
}
FeatureState PortableNetworkPlatform::featureState(PlatformFeature feature)const{
    if(feature==PlatformFeature::Interfaces||feature==PlatformFeature::Addresses)return {Availability::ReadOnly,Verification::Unverified,"Available through Qt's native interface provider. Configuration writes are unavailable."};return {Availability::Unsupported,Verification::Unverified,unsupported().message};
}
Result<QVector<Observation<NetworkInterface>>> PortableNetworkPlatform::interfaces(const TaskContext &context){
    auto ready=context.check();if(!ready)return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
    const auto native=QNetworkInterface::allInterfaces();if(native.isEmpty())return Result<QVector<Observation<NetworkInterface>>>::failure({ErrorCode::Network,"The native interface inventory is unavailable or access was denied. An empty result does not verify network state.",true,"platform"});
    QVector<Observation<NetworkInterface>> result;const auto now=QDateTime::currentDateTimeUtc();
    for(const auto &nic:native){
        ready=context.check();if(!ready)return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());if(!nic.isValid())continue;
        NetworkInterface value;value.nativeId=QString::number(nic.index());value.hostId=identity(descriptor_.hostIdentity);value.id=identity(descriptor_.hostIdentity+"/"+value.nativeId+"/"+nic.name());value.name=nic.humanReadableName().isEmpty()?nic.name():nic.humanReadableName();value.kind=kind(nic.type());value.operational=nic.flags().testFlag(QNetworkInterface::IsRunning);
        if(nic.maximumTransmissionUnit()>0)value.mtu=quint32(nic.maximumTransmissionUnit());auto hardware=nic.hardwareAddress().remove(':').remove('-');static QRegularExpression hex("^(?:[a-fA-F0-9]{2}){1,32}$");if(hex.match(hardware).hasMatch())value.hardwareAddress=QByteArray::fromHex(hardware.toLatin1());
        for(const auto &entry:nic.addressEntries()){auto address=IpAddress::parse(entry.ip().toString());if(address&&entry.prefixLength()>=0&&entry.prefixLength()<=address.value().bits())value.addresses.push_back({address.value(),entry.prefixLength(),AddressOrigin::Unknown,{},{}});}
        auto valid=value.validate();if(!valid)return Result<QVector<Observation<NetworkInterface>>>::failure(valid.error());
        result.push_back({value,{QUuid::createUuid(),value.id,EvidenceKind::Observed,"Qt.QNetworkInterface",descriptor_.name,now,{},10000,Availability::ReadOnly,{}}});
    }
    ready=context.check();return ready?Result<QVector<Observation<NetworkInterface>>>::success(result):Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
}
Result<QVector<Observation<InterfaceAddress>>> PortableNetworkPlatform::addresses(const QString &nativeId,const TaskContext &context){
    auto values=interfaces(context);if(!values)return Result<QVector<Observation<InterfaceAddress>>>::failure(values.error());
    for(const auto &nic:values.value())if(nic.value.nativeId==nativeId){QVector<Observation<InterfaceAddress>> result;for(const auto &address:nic.value.addresses)result.push_back({address,nic.evidence});return Result<QVector<Observation<InterfaceAddress>>>::success(result);}return Result<QVector<Observation<InterfaceAddress>>>::failure({ErrorCode::Conflict,"The requested interface no longer exists.",true,"platform"});
}
Result<QVector<Observation<Route>>> PortableNetworkPlatform::routes(const TaskContext &context){auto ready=context.check();return Result<QVector<Observation<Route>>>::failure(ready?unsupported():ready.error());}
Result<QVector<Observation<ResolverConfiguration>>> PortableNetworkPlatform::resolvers(const TaskContext &context){auto ready=context.check();return Result<QVector<Observation<ResolverConfiguration>>>::failure(ready?unsupported():ready.error());}
Status PortableNetworkPlatform::apply(const PlatformChange &change,const PrivilegePermit &,const TaskContext &context){auto ready=context.check();if(!ready)return ready;auto valid=change.validate();return valid?Status::failure(unsupported()):valid;}
}
