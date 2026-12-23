#pragma once
#include <QWidget>
namespace netraxis {
class IpTimeSupportPage final : public QWidget {
    Q_OBJECT
  public:
    explicit IpTimeSupportPage(QWidget *parent = nullptr);
};
} // namespace netraxis
