# Netraxis

[English](README.md) | [한국어](README.ko.md)

네트워크·인터넷 환경을 통합 관리하는 C++20 / Qt 6 데스크톱 애플리케이션입니다.

C++20 컴파일러, CMake 3.24 이상, Ninja, Qt 6.4 이상(Widgets·Network·SQL 및 SQLite 드라이버)이 필요합니다.

```sh
cmake --preset release
cmake --build --preset release
```

필요하면 `CMAKE_PREFIX_PATH`에 Qt 설치 경로를 지정합니다. Linux는 `build/release/netraxis`, Windows는 `build/release/netraxis.exe`, macOS는 `build/release/netraxis.app`을 실행합니다. Windows의 MSVC Qt 패키지는 개발자 셸에서 빌드합니다.
