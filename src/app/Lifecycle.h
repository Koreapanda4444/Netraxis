#pragma once
#include <QLocalServer>
#include <QLockFile>
#include <QObject>
#include <memory>
namespace netraxis {
class Lifecycle final : public QObject {
    Q_OBJECT
  public:
    enum class Start { Primary, Activated, Blocked, Failed };
    Start start();
    QString error() const {
        return error_;
    }
    void stop();
    ~Lifecycle() override {
        stop();
    }
  signals:
    void activationRequested();

  private:
    std::unique_ptr<QLockFile> lock_;
    QLocalServer server_;
    QString error_;
    bool primary_ = false;
};
} // namespace netraxis
