#include "IpTimeSupportPage.h"
#include "routers/IpTimeSupport.h"
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
namespace netraxis {
IpTimeSupportPage::IpTimeSupportPage(QWidget *parent) : QWidget(parent) {
    setObjectName("ipTimeSupportPage");
    auto *layout = new QVBoxLayout(this);
    auto *summary = new QLabel(
        tr("No verified ipTIME model/firmware provider is bundled. All ipTIME authentication, WAN/LAN/device "
           "reads, DHCP/lease reads, mapping inventory and mapping writes are unsupported. No credentials "
           "are read or sent, no vendor management endpoints are guessed, and no alternative API is tried."));
    summary->setWordWrap(true);
    summary->setTextFormat(Qt::PlainText);
    layout->addWidget(summary);
    auto *form = new QFormLayout;
    auto *model = new QLineEdit, *firmware = new QLineEdit;
    model->setObjectName("ipTimeModelHint");
    firmware->setObjectName("ipTimeFirmwareHint");
    model->setMaxLength(128);
    firmware->setMaxLength(128);
    form->addRow(tr("Model label (operator supplied; unverified)"), model);
    form->addRow(tr("Exact firmware label (unverified)"), firmware);
    layout->addLayout(form);
    auto *check = new QPushButton(tr("Check local support catalog"));
    check->setObjectName("ipTimeCheckSupport");
    layout->addWidget(check);
    auto *decision = new QLabel;
    decision->setWordWrap(true);
    decision->setTextFormat(Qt::PlainText);
    decision->setObjectName("ipTimeSupportDecision");
    layout->addWidget(decision);
    connect(check, &QPushButton::clicked, this, [model, firmware, decision] {
        IpTimeSupportCatalog catalog;
        auto hint = IpTimeModelHint{model->text().trimmed(), firmware->text().trimmed()};
        auto valid = hint.validate();
        if (!valid) {
            decision->setText(valid.error().message);
            return;
        }
        auto result = catalog.lookup(hint);
        decision->setText(tr("%1 / %2: Unsupported · Unverified\n%3\n%4")
                              .arg(result.model, result.firmware, result.state.reason, result.proof));
    });
    auto *matrix = new QTableWidget(5, 6);
    matrix->setObjectName("ipTimeCapabilityMatrix");
    matrix->setHorizontalHeaderLabels({tr("Model / firmware"), tr("Feature"), tr("Support"),
                                       tr("API documentation"), tr("Device validation"), tr("Tested date")});
    matrix->setEditTriggers(QAbstractItemView::NoEditTriggers);
    matrix->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    for (int i = 0; i < 5; ++i) {
        QStringList row{tr("All unverified models / firmware"),
                        ipTimeFeatureName(IpTimeFeature(i)),
                        tr("Unsupported"),
                        tr("None supplied"),
                        tr("No device evidence"),
                        tr("Unverified")};
        for (int c = 0; c < row.size(); ++c)
            matrix->setItem(i, c, new QTableWidgetItem(row[c]));
    }
    layout->addWidget(matrix);
    auto *requirements = new QLabel(
        tr("Enabling a future model requires exact device-reported model, firmware and API revision; "
           "reviewed management documentation; owner-device authentication/read/write/readback tests; and a "
           "reviewed implementation. A model name, a generic HTTP response or a newer firmware number never "
           "extends support automatically. Generic native gateway observation and explicitly selected "
           "standards protocols are separate providers and do not establish ipTIME vendor API support."));
    requirements->setWordWrap(true);
    requirements->setTextFormat(Qt::PlainText);
    layout->addWidget(requirements);
    layout->addStretch();
}
} // namespace netraxis
