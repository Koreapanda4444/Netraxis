#include "StatusSurface.h"
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
namespace netraxis {
StatusSurface::StatusSurface(const FeatureState &state, QWidget *parent) : QFrame(parent) {
    setFrameShape(QFrame::StyledPanel);
    auto *layout = new QVBoxLayout(this);
    title_ = new QLabel(this);
    reason_ = new QLabel(this);
    retry_ = new QPushButton(tr("Retry"), this);
    title_->setTextFormat(Qt::PlainText);
    reason_->setTextFormat(Qt::PlainText);
    reason_->setWordWrap(true);
    layout->addWidget(title_);
    layout->addWidget(reason_);
    layout->addWidget(retry_);
    connect(retry_, &QPushButton::clicked, this, &StatusSurface::retryRequested);
    setState(state);
}
void StatusSurface::setState(const FeatureState &state) {
    title_->setText(availabilityLabel(state.availability) + " · " + verificationLabel(state.verification));
    reason_->setText(state.reason);
    retry_->hide();
    setAccessibleName(title_->text());
    setAccessibleDescription(state.reason);
}
void StatusSurface::setError(const Error &error) {
    auto support = error.code == ErrorCode::Unsupported        ? Availability::Unsupported
                   : error.code == ErrorCode::PermissionDenied ? Availability::RequiresElevation
                                                               : Availability::Unknown;
    setState({support, Verification::Failed, error.message});
    retry_->setVisible(error.retryable);
}
} // namespace netraxis
