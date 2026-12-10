# Netraxis

[English](README.md) | [한국어](README.ko.md)

A C++20 / Qt 6 desktop application for unified network and internet management.

Build with a C++20 compiler, CMake 3.24+, Ninja and Qt 6.4+ (Widgets, Network, SQL and SQLite driver):

```sh
cmake --preset release
cmake --build --preset release
```

Set `CMAKE_PREFIX_PATH` to your Qt installation if needed. Run `build/release/netraxis` on Linux, `build/release/netraxis.exe` on Windows or `build/release/netraxis.app` on macOS. The MSVC Qt package requires a developer shell on Windows.
