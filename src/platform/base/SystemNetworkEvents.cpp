#include "SystemNetworkEvents.h"
#include <QCoreApplication>
#include <QNetworkInformation>
#include <QThread>
namespace netraxis {
SystemNetworkEvents::SystemNetworkEvents(QObject *parent) : QObject(parent) {
    qRegisterMetaType<SystemNetworkEvent>();
}
SystemNetworkEvents::~SystemNetworkEvents(){stop();}
Status SystemNetworkEvents::start() {
    if (!QCoreApplication::instance() || QThread::currentThread() != QCoreApplication::instance()->thread() ||
        QThread::currentThread() != thread())
        return Status::failure({ErrorCode::InvalidInput,
                                "System events must be initialized on the application thread.", false,
                                "events"});
    if (active_) return success();
    native_=createNativeWatcher();
    if(native_){
        connect(native_.get(),&NativeWatcher::networkChanged,this,[this](const QString &source){publish(NetworkEventKind::NativeStateChanged,{},source);});
        auto started=native_->start();if(started){active_=true;state_=native_->state();emit availabilityChanged();return success();}
        native_->stop();native_.reset();
    }
    if (!QNetworkInformation::instance() && !QNetworkInformation::loadDefaultBackend()) {
        state_ = {Availability::Unsupported, Verification::Skipped,
                  "No native Qt network information provider is available."};
        emit availabilityChanged();
        return Status::failure({ErrorCode::Unsupported, state_.reason, false, "events"});
    }
    auto *provider = QNetworkInformation::instance();
    if (!provider || provider->supportedFeatures() == QNetworkInformation::Features{}) {
        state_ = {Availability::Unsupported, Verification::Skipped,
                  "The loaded provider exposes no network event features."};
        emit availabilityChanged();
        return Status::failure({ErrorCode::Unsupported, state_.reason, false, "events"});
    }
    const auto source = "Qt.QNetworkInformation/" + provider->backendName();
    if (provider->supports(QNetworkInformation::Feature::Reachability))
        connections_.push_back(
            connect(provider, &QNetworkInformation::reachabilityChanged, this, [this, source](auto value) {
                publish(NetworkEventKind::ReachabilityReported, int(value), source);
            }));
    if (provider->supports(QNetworkInformation::Feature::TransportMedium))
        connections_.push_back(
            connect(provider, &QNetworkInformation::transportMediumChanged, this, [this, source](auto value) {
                publish(NetworkEventKind::TransportReported, int(value), source);
            }));
    if (provider->supports(QNetworkInformation::Feature::CaptivePortal))
        connections_.push_back(connect(
            provider, &QNetworkInformation::isBehindCaptivePortalChanged, this,
            [this, source](bool value) { publish(NetworkEventKind::CaptivePortalReported, value, source); }));
    if (provider->supports(QNetworkInformation::Feature::Metered))
        connections_.push_back(
            connect(provider, &QNetworkInformation::isMeteredChanged, this, [this, source](bool value) {
                publish(NetworkEventKind::MeteringReported, value, source);
            }));
    active_ = true;
    state_ = {Availability::ReadOnly, Verification::Unverified,
              "Subscribed to " + source +
                  ". Reports request collection and do not prove service reachability."};
    emit availabilityChanged();
    return success();
}
void SystemNetworkEvents::publish(NetworkEventKind kind, const QVariant &value, const QString &source) {
    if (active_)
        emit changed({++sequence_, kind, QDateTime::currentDateTimeUtc(), source, value, true});
}
void SystemNetworkEvents::stop() {
    active_=false;if(native_){native_->stop();native_.reset();}
    for (const auto &connection : std::as_const(connections_))
        disconnect(connection);
    connections_.clear();
    active_ = false;
    state_ = {Availability::Unknown, Verification::Skipped, "System event subscription is stopped."};
    emit availabilityChanged();
}
} // namespace netraxis
