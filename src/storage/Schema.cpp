#include "Schema.h"
#include <QDateTime>
#include <QFile>
#include <QSqlQuery>
namespace netraxis {
Status Schema::migrate(SqliteStore &store) {
    auto ready = store.checkThread();
    if (!ready)
        return ready;
    int version = 0;
    {
        QSqlQuery check(store.database());
        if (!check.exec("PRAGMA quick_check") || !check.next() || check.value(0).toString() != "ok")
            return Status::failure(
                {ErrorCode::CorruptData, "Database integrity check failed.", false, "schema"});
        if (!check.exec("PRAGMA user_version") || !check.next())
            return Status::failure(storageError("Read schema version"));
        version = check.value(0).toInt();
    }
    if (version < 0 || version > Version)
        return Status::failure({ErrorCode::Unsupported,
                                "This database schema is not supported by this build.", false, "schema"});
    if (version > 0 && version < Version) {
        const auto backup =
            store.path() + ".migration-" + QDateTime::currentDateTimeUtc().toString("yyyyMMddhhmmsszzz");
        QFile file(backup);
        if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly) ||
            !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner))
            return Status::failure(storageError("Protect migration backup"));
        file.close();
        QSqlQuery q(store.database());
        q.prepare("VACUUM INTO ?");
        q.addBindValue(backup);
        if (!q.exec()) {
            QFile::remove(backup);
            return Status::failure(storageError("Create migration backup"));
        }
    }
    auto migrated = store.transaction([&]() -> Status {
        QStringList statements;
        if (version < 1)
            statements = {
                "CREATE TABLE workspaces(id TEXT PRIMARY KEY,name TEXT NOT NULL,created_at TEXT NOT NULL)",
                "CREATE TABLE hosts(id TEXT PRIMARY KEY,workspace_id TEXT NOT NULL REFERENCES workspaces(id) "
                "ON DELETE CASCADE,payload TEXT NOT NULL)",
                "CREATE TABLE interfaces(id TEXT PRIMARY KEY,host_id TEXT NOT NULL REFERENCES hosts(id) ON "
                "DELETE CASCADE,payload TEXT NOT NULL)",
                "CREATE TABLE routers(id TEXT PRIMARY KEY,workspace_id TEXT NOT NULL REFERENCES "
                "workspaces(id) ON DELETE CASCADE,payload TEXT NOT NULL)",
                "CREATE TABLE devices(id TEXT PRIMARY KEY,workspace_id TEXT NOT NULL REFERENCES "
                "workspaces(id) ON DELETE CASCADE,payload TEXT NOT NULL)"};
        if (version < 2)
            statements.append(QStringList{"CREATE TABLE observations(id TEXT PRIMARY KEY,subject_id TEXT NOT "
                                          "NULL,observed_at INTEGER NOT NULL,payload TEXT NOT NULL)",
                                          "CREATE INDEX observation_age ON observations(observed_at,id)"});
        if (version < 3)
            statements.append(
                {"ALTER TABLE workspaces ADD COLUMN description TEXT NOT NULL DEFAULT ''",
                 "ALTER TABLE workspaces ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN "
                 "(0,1))",
                 "ALTER TABLE workspaces ADD COLUMN policy INTEGER NOT NULL DEFAULT 1 CHECK(policy IN (0,1))",
                 "ALTER TABLE workspaces ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''"});
        if (version < 4)
            statements.append(
                {"CREATE TABLE workspace_fingerprints(id TEXT PRIMARY KEY,workspace_id TEXT NOT NULL "
                 "REFERENCES workspaces(id) ON DELETE CASCADE,digest TEXT NOT NULL,observed_at INTEGER NOT "
                 "NULL,payload TEXT NOT NULL,UNIQUE(workspace_id,digest))",
                 "CREATE INDEX workspace_fingerprint_owner ON workspace_fingerprints(workspace_id)"});
        if (version < 5)
            statements.append(
                QStringList{"CREATE TABLE workspace_router_links(workspace_id TEXT NOT NULL REFERENCES "
                            "workspaces(id) ON DELETE CASCADE,router_id TEXT NOT NULL REFERENCES "
                            "routers(id) ON DELETE CASCADE,PRIMARY KEY(workspace_id,router_id))",
                            "CREATE INDEX workspace_router_reference ON workspace_router_links(router_id)",
                            "CREATE TABLE workspace_device_links(workspace_id TEXT NOT NULL REFERENCES "
                            "workspaces(id) ON DELETE CASCADE,device_id TEXT NOT NULL REFERENCES "
                            "devices(id) ON DELETE CASCADE,PRIMARY KEY(workspace_id,device_id))",
                            "CREATE INDEX workspace_device_reference ON workspace_device_links(device_id)",
                            "INSERT INTO workspace_router_links SELECT workspace_id,id FROM routers",
                            "INSERT INTO workspace_device_links SELECT workspace_id,id FROM devices"});
        if (version < 6)
            statements.append(
                {"ALTER TABLE observations ADD COLUMN workspace_id TEXT REFERENCES workspaces(id) ON DELETE "
                 "CASCADE",
                 "CREATE INDEX workspace_observation_age ON observations(workspace_id,observed_at,id)"});
        if (version < 7)
            statements.append(
                {"CREATE TABLE lan_devices(workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE "
                 "CASCADE,device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,identity_key TEXT "
                 "NOT NULL,first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,payload TEXT NOT "
                 "NULL,PRIMARY KEY(workspace_id,device_id),UNIQUE(workspace_id,identity_key))",
                 "CREATE INDEX lan_device_profile ON lan_devices(device_id)"});
        if (version < 8)
            statements.append(
                {"CREATE TABLE lan_observation_links(observation_id TEXT PRIMARY KEY REFERENCES "
                 "observations(id) ON DELETE CASCADE,workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON "
                 "DELETE CASCADE,device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,kind TEXT NOT NULL "
                 "CHECK(kind IN ('device','snapshot','reachability')))",
                 "CREATE INDEX lan_observation_owner ON lan_observation_links(workspace_id,device_id)",
                 "CREATE TRIGGER delete_workspace_lan_history BEFORE DELETE ON workspaces BEGIN DELETE FROM "
                 "observations WHERE id IN(SELECT observation_id FROM lan_observation_links WHERE "
                 "workspace_id=OLD.id); END",
                 "CREATE TRIGGER delete_device_lan_history BEFORE DELETE ON devices BEGIN DELETE FROM "
                 "observations WHERE id IN(SELECT observation_id FROM lan_observation_links WHERE "
                 "device_id=OLD.id); END"});
        if (version < 9)
            statements.append(
                QStringList{"CREATE TABLE device_preferences(device_id TEXT PRIMARY KEY REFERENCES "
                            "devices(id) ON DELETE CASCADE,alias TEXT NOT NULL DEFAULT '',category "
                            "INTEGER NOT NULL DEFAULT 0 CHECK(category BETWEEN 0 AND 8),favorite INTEGER "
                            "NOT NULL DEFAULT 0 CHECK(favorite IN(0,1)))"});
        if (version < 10)
            statements.append(QStringList{"CREATE TABLE router_preferences(router_id TEXT PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,payload TEXT NOT NULL)"});
        if (version < 11)
            statements.append(QStringList{"CREATE TABLE router_identity_bindings(router_id TEXT PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,payload TEXT NOT NULL)"});
        if (version < 12)
            statements.append(QStringList{"CREATE TABLE router_operations(id TEXT PRIMARY KEY,router_id TEXT NOT NULL REFERENCES routers(id) ON DELETE CASCADE,workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,resource TEXT NOT NULL,target_digest BLOB NOT NULL,desired_digest BLOB NOT NULL,state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 5),created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL)","CREATE INDEX router_operation_owner ON router_operations(router_id,updated_at)"});
        if (version < 13)
            statements.append(QStringList{"CREATE TABLE router_trust(router_id TEXT PRIMARY KEY REFERENCES routers(id) ON DELETE CASCADE,payload TEXT NOT NULL)"});
        if (version < 14)
            statements.append(QStringList{"CREATE TABLE published_services(id TEXT PRIMARY KEY,workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 5),created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,payload TEXT NOT NULL)","CREATE INDEX publication_workspace ON published_services(workspace_id,updated_at)","CREATE TABLE managed_service_settings(id TEXT PRIMARY KEY,publication_id TEXT NOT NULL REFERENCES published_services(id) ON DELETE CASCADE,device_id TEXT NOT NULL,resource_id TEXT NOT NULL,desired_digest BLOB NOT NULL,ordinal INTEGER NOT NULL,payload TEXT NOT NULL,UNIQUE(device_id,resource_id),UNIQUE(publication_id,ordinal))"});
        if (version < 15)
            statements.append(QStringList{"CREATE TABLE change_runs(id TEXT PRIMARY KEY,publication_id TEXT NOT NULL REFERENCES published_services(id) ON DELETE CASCADE,workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,owner_session TEXT NOT NULL,plan_digest BLOB NOT NULL,state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 6),created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,plan_payload TEXT NOT NULL,result_payload TEXT NOT NULL)","CREATE INDEX change_run_workspace ON change_runs(workspace_id,updated_at)","CREATE TABLE change_steps(run_id TEXT NOT NULL REFERENCES change_runs(id) ON DELETE CASCADE,id TEXT NOT NULL,ordinal INTEGER NOT NULL,state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 9),payload TEXT NOT NULL,PRIMARY KEY(run_id,id),UNIQUE(run_id,ordinal))","CREATE TABLE change_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,run_id TEXT NOT NULL,step_id TEXT NOT NULL,state INTEGER NOT NULL,at INTEGER NOT NULL,payload TEXT NOT NULL,FOREIGN KEY(run_id,step_id) REFERENCES change_steps(run_id,id) ON DELETE CASCADE)"});
        if (version < 16)
            statements.append(QStringList{"CREATE TABLE network_assertions(id TEXT PRIMARY KEY,workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,updated_at INTEGER NOT NULL,payload TEXT NOT NULL)","CREATE INDEX assertion_workspace ON network_assertions(workspace_id,updated_at)"});
        for (const auto &sql : statements) {
            auto result = store.exec(sql);
            if (!result)
                return result;
        }
        return store.exec(QString("PRAGMA user_version=%1").arg(Version));
    });
    if (!migrated)
        return migrated;
    for (auto table : {"workspaces", "hosts", "interfaces", "routers", "devices", "observations",
                       "workspace_fingerprints"}) {
        auto result = store.exec(QString("SELECT * FROM %1 LIMIT 0").arg(table));
        if (!result)
            return result;
    }
    QSqlQuery check(store.database());
    if (!check.exec("PRAGMA foreign_key_check") || check.next())
        return Status::failure(
            {ErrorCode::CorruptData, "Database relationships are inconsistent.", false, "schema"});
    return success();
}
} // namespace netraxis
