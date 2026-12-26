#include "app/Lifecycle.h"
#include "core/Logger.h"
#include "core/Settings.h"
#include "core/TaskManager.h"
#include "platform/base/PlatformFactory.h"
#include "platform/base/CredentialStore.h"
#include "platform/base/PlatformReport.h"
#include "platform/base/SystemNetworkEvents.h"
#include "storage/CoreRepository.h"
#include "storage/Schema.h"
#include "ui/MainWindow.h"
#include "verification/VerificationCheck.h"
#include "workspaces/NetworkFingerprintBuilder.h"
#include <QApplication>
#include <QCommandLineParser>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QStatusBar>
#include <QTextStream>
int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QCoreApplication::setOrganizationName("Netraxis");
    QCoreApplication::setApplicationName("Netraxis");
    QCoreApplication::setApplicationVersion("0.1.0");
    QCommandLineParser parser;
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addOption({"platform-report",
                      "Report read-only native network inventories, capability limits and errors as JSON."});
    parser.addOption({"credential-check",
                      "Verify one synthetic native credential round trip without reading user credentials."});
    parser.addOption({"verification-check", "Verify diagnostic parsing, statistics and loopback-only TCP/UDP "
                                            "behavior without external traffic or configuration changes."});
    parser.process(app);
    if (parser.isSet("verification-check")) {
        const auto report = netraxis::verificationSelfCheck();
        QTextStream(stdout) << QJsonDocument(report).toJson(QJsonDocument::Compact) << Qt::endl;
        return report.value("status") == "observed" ? 0 : report.value("status") == "unavailable" ? 2 : 1;
    }
    if (parser.isSet("credential-check")) {
        netraxis::TaskContext context(std::make_shared<std::atomic_bool>(false), QDeadlineTimer(15000));
        auto result = netraxis::credentialStoreSelfCheck(context);
        QJsonObject report{{"status", result ? "observed" : "unavailable"}, {"syntheticOnly", true}};
        if (result)
            report.insert("detail", result.value());
        else {
            report.insert("error", result.error().message);
            report.insert("errorCode", int(result.error().code));
        }
        QTextStream(stdout) << QJsonDocument(report).toJson(QJsonDocument::Compact) << Qt::endl;
        return result ? 0 : 2;
    }
    if (parser.isSet("platform-report")) {
        auto backend = netraxis::createNetworkPlatform();
        if (!backend) {
            QTextStream(stdout) << QJsonDocument(QJsonObject{{"status", "unavailable"},
                                                             {"error", backend.error().message}})
                                       .toJson(QJsonDocument::Compact)
                                << Qt::endl;
            return 2;
        }
        netraxis::TaskContext context(std::make_shared<std::atomic_bool>(false), QDeadlineTimer(10000));
        auto snapshot = netraxis::readPlatformSnapshot(*backend.value(), context);
        auto report = netraxis::platformReport(snapshot);
        auto fingerprints = netraxis::NetworkFingerprintBuilder::build(snapshot);
        QJsonObject recognition{{"status", fingerprints ? "observed" : "unavailable"},
                                {"automaticNetworkChanges", false}};
        if (fingerprints) {
            recognition.insert("connections", int(fingerprints.value().size()));
            int factors = 0;
            for (const auto &network : fingerprints.value())
                factors += network.factors.size();
            recognition.insert("signals", factors);
        } else
            recognition.insert("error", fingerprints.error().message);
        report.insert("networkRecognition", recognition);
        netraxis::SystemNetworkEvents events;
        events.start();
        auto state = events.state();
        report.insert("events", QJsonObject{{"availability", netraxis::availabilityLabel(state.availability)},
                                            {"verification", netraxis::verificationLabel(state.verification)},
                                            {"reason", state.reason}});
        events.stop();
        QTextStream(stdout) << QJsonDocument(report).toJson(QJsonDocument::Compact) << Qt::endl;
        return snapshot.interfaces.observations ? 0 : 2;
    }
    netraxis::Lifecycle lifecycle;
    const auto started = lifecycle.start();
    if (started == netraxis::Lifecycle::Start::Activated)
        return 0;
    if (started != netraxis::Lifecycle::Start::Primary) {
        QMessageBox::warning(nullptr, "Netraxis", lifecycle.error());
        return 2;
    }
    netraxis::Logger logger;
    const auto logging = logger.open();
    if (logging)
        logger.write(netraxis::LogLevel::Info, netraxis::LogEvent::Started);
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &app,
                     [&] { logger.write(netraxis::LogLevel::Info, netraxis::LogEvent::Stopping); });
    netraxis::SettingsStore settingsStore;
    const auto loaded = settingsStore.load();
    auto settings = loaded ? loaded.value() : netraxis::RuntimeSettings{};
    logger.setLevel(settings.logLevel);
    netraxis::TaskManager tasks;
    tasks.setConcurrency(settings.workerLimit);
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &tasks, &netraxis::TaskManager::shutdown);
    netraxis::SqliteStore database;
    const auto path = netraxis::SqliteStore::defaultPath();
    const auto opened = path ? database.open(path.value()) : netraxis::Status::failure(path.error());
    const auto schema = opened ? netraxis::Schema::migrate(database) : opened;
    std::unique_ptr<netraxis::CoreRepository> repository;
    if (schema)
        repository = std::make_unique<netraxis::CoreRepository>(database);
    netraxis::MainWindow window(tasks, settingsStore, settings);
    window.setRepository(repository.get());
    window.setObservationStore(schema ? &database : nullptr);
    if (!schema)
        window.showError(schema.error());
    if (schema && loaded)
        window.setDatabasePath(database.path());
    QObject::connect(&window, &netraxis::MainWindow::dataDeleted, &app,
                     [&] { logger.write(netraxis::LogLevel::Info, netraxis::LogEvent::DataDeleted); });
    QObject::connect(&window, &netraxis::MainWindow::settingsChanged, &app, [&] {
        logger.setLevel(settings.logLevel);
        logger.write(netraxis::LogLevel::Info, netraxis::LogEvent::SettingsSaved);
        if (schema)
            window.setDatabasePath(database.path());
    });
    if (!logging)
        window.statusBar()->showMessage(logging.error().message);
    QObject::connect(&lifecycle, &netraxis::Lifecycle::activationRequested, &window, [&] {
        window.showNormal();
        window.raise();
        window.activateWindow();
    });
    QObject::connect(&app, &QCoreApplication::aboutToQuit, &lifecycle, &netraxis::Lifecycle::stop);
    if (!lifecycle.error().isEmpty())
        window.statusBar()->showMessage(lifecycle.error());
    if (!loaded)
        window.showError(loaded.error());
    window.show();
    return app.exec();
}
