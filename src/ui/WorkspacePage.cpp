#include "WorkspacePage.h"
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
namespace netraxis {
WorkspacePage::WorkspacePage(QWidget *parent) : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    auto *actions = new QHBoxLayout;
    auto *add = new QPushButton(tr("Add workspace"));
    auto *rename = new QPushButton(tr("Rename"));
    auto *remove = new QPushButton(tr("Delete workspace"));
    actions->addWidget(add);
    actions->addWidget(rename);
    actions->addWidget(remove);
    actions->addStretch();
    layout->addLayout(actions);
    table_ = new QTableWidget(0, 2, this);
    table_->setHorizontalHeaderLabels({tr("Workspace"), tr("Created")});
    table_->horizontalHeader()->setStretchLastSection(true);
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(table_);
    setEnabled(false);
    connect(add, &QPushButton::clicked, this, [this] {
        bool ok = false;
        auto name = QInputDialog::getText(this, tr("Add workspace"), tr("Name"), QLineEdit::Normal, {}, &ok);
        if (!ok || !repository_)
            return;
        auto result =
            repository_->save(NetworkWorkspace{QUuid::createUuid(), name, QDateTime::currentDateTimeUtc()});
        if (!result)
            QMessageBox::warning(this, tr("Workspace"), result.error().message);
        reload();
    });
    connect(rename, &QPushButton::clicked, this, [this] {
        int row = table_->currentRow();
        if (row < 0 || row >= records_.size() || !repository_)
            return;
        auto record = records_[row];
        bool ok = false;
        auto name = QInputDialog::getText(this, tr("Rename workspace"), tr("Name"), QLineEdit::Normal,
                                          record.name, &ok);
        if (!ok)
            return;
        record.name = name;
        auto result = repository_->save(record);
        if (!result)
            QMessageBox::warning(this, tr("Workspace"), result.error().message);
        reload();
    });
    connect(remove, &QPushButton::clicked, this, [this] {
        int row = table_->currentRow();
        if (row < 0 || row >= records_.size() || !repository_)
            return;
        if (QMessageBox::question(this, tr("Delete workspace"),
                                  tr("Delete this workspace and its saved hosts and devices?")) !=
            QMessageBox::Yes)
            return;
        auto result = repository_->remove(EntityKind::Workspace, records_[row].id);
        if (!result)
            QMessageBox::warning(this, tr("Workspace"), result.error().message);
        reload();
    });
}
void WorkspacePage::setRepository(CoreRepository *repository) {
    repository_ = repository;
    setEnabled(repository_);
    reload();
}
void WorkspacePage::reload() {
    table_->setRowCount(0);
    records_.clear();
    if (!repository_)
        return;
    auto result = repository_->workspaces();
    if (!result) {
        QMessageBox::warning(this, tr("Workspaces"), result.error().message);
        return;
    }
    records_ = result.value();
    for (const auto &record : records_) {
        int row = table_->rowCount();
        table_->insertRow(row);
        table_->setItem(row, 0, new QTableWidgetItem(record.name));
        table_->setItem(row, 1, new QTableWidgetItem(record.createdAt.toLocalTime().toString(Qt::ISODate)));
    }
}
} // namespace netraxis
