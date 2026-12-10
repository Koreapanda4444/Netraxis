# Netraxis

[English](README.md) | [한국어](README.ko.md)

A C++20 / Qt 6 desktop application for unified network and internet management.

Build with a C++20 compiler, CMake 3.24+, Ninja and Qt 6.4+ (Widgets, Network, SQL and SQLite driver):

```sh
cmake --preset release
cmake --build --preset release
```

Set `CMAKE_PREFIX_PATH` to your Qt installation if needed. Run `build/release/netraxis` on Linux, `build/release/netraxis.exe` on Windows or `build/release/netraxis.app` on macOS. The MSVC Qt package requires a developer shell on Windows.

## Features

- View the selected OS backend, process permissions and support for each operation.
- Collect local interfaces, IPv4/IPv6 addresses, MTU and link state through Qt's native provider. Refresh and cancel collection without blocking the window.
- Distinguish unavailable, partial, unverified and stale observations. Local interface state does not verify internet or remote service reachability.
- Save and manage workspaces with validated network records in SQLite.
- Retain observation history by age and storage budget while preserving saved profiles. Run cleanup manually or every 15 minutes.
- Delete saved network data and migration backups after an explicit confirmation.
- Configure task concurrency, operation timeouts, retention and event log level; check application storage from Diagnostics.

Route and DNS inventory and native configuration writes are currently unsupported. Configuration transaction contracts capture restorable state, require approval for the change and its recovery, detect state drift and report recovery failure separately.

## Local data

Settings, the SQLite database and bounded event logs use Qt's per-user application data directory. Logs accept fixed event identifiers and error codes, not arbitrary user content. Device records store credential references rather than passwords or tokens.

SQLite uses WAL, foreign keys, schema validation and private migration backups. Cleanup uses secure deletion, WAL truncation and compaction. It cannot guarantee erasure from physical media or independent system backups. The storage budget applies to observation records; saved profiles are preserved.

Backend operations are serialized per coordinator. Cancellation and deadlines are cooperative: synchronous native calls run outside the UI thread and cannot be forcibly interrupted.

`--platform-report` prints the selected provider and observed interface count as JSON. It exits with a nonzero code if native inventory is unavailable.
