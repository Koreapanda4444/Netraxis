#pragma once
#include "core/Availability.h"
#include "core/Result.h"
#include <QFrame>
class QLabel;
class QPushButton;
namespace netraxis {
class StatusSurface final : public QFrame {
    Q_OBJECT
  public:
    StatusSurface(const FeatureState &state, QWidget *parent = nullptr);
    void setState(const FeatureState &state);
    void setError(const Error &error);
  signals:
    void retryRequested();

  private:
    QLabel *title_, *reason_;
    QPushButton *retry_;
};
} // namespace netraxis
