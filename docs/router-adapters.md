# Router adapters

Netraxis loads native adapters implementing `IRouterAdapter` from `src/routers/RouterAdapter.h`. Build against the same Netraxis checkout, Qt version, compiler ABI and architecture as the host. The interface identifier is `io.netraxis.RouterAdapter/2.0`.

A provider implements `descriptor()` and the documented operations it supports. Unimplemented identity, authentication, list, read, write and probe operations return `Unsupported`. A profile explicitly selects an adapter ID; priority orders compatible candidates and never substitutes a different vendor automatically.

## Build and manifest

Within a build that includes the Netraxis targets:

```cmake
set(CMAKE_AUTOMOC ON)
add_library(example_adapter MODULE ExampleAdapter.cpp)
target_link_libraries(example_adapter PRIVATE netraxis_routers)
```

Declare the Qt plugin interface on a QObject subclass that also implements `IRouterAdapter`:

```cpp
Q_OBJECT
Q_PLUGIN_METADATA(IID NetraxisRouterAdapterIID FILE "adapter.json")
Q_INTERFACES(netraxis::IRouterAdapter)
```

The adjacent manifest identifies the API and must match the runtime descriptor:

```json
{"api": 2, "id": "example.router", "version": "1.0.0"}
```

IDs use lowercase letters, digits, dots, underscores and hyphens, beginning with a letter. IDs are unique; priorities range from -100 to 100. A registry accepts up to 64 adapters and libraries up to 64 MiB. Duplicate IDs, incompatible metadata and mismatched descriptors are rejected.

Automatic discovery reads only `plugins/routers` beneath Qt's application executable directory and ignores symlinks. Users can explicitly select a trusted library in Routers. Native plugins run with the application's permissions. The host does not search the current directory, download providers or sandbox plugin code. Keep provider descriptors immutable; operation calls are serialized through their registry handle and execute outside the UI thread. Provider and loader lifetimes extend through pending operations.

## Observations and access

A router call carries a linked workspace, the current network context and a time-limited LAN permit. Probe only the explicitly configured router inside that subnet using documented, bounded operations. Honor `TaskContext` cancellation and deadlines. Do not enumerate addresses, ports, credentials or undocumented paths. Configuration writes require an approved change workflow; the current settings UI validates drafts and never calls `write()`.

Probe reports contain identity, capabilities, prerequisites, schemas and observation times. Device identity and management capabilities require evidence attributed to that router. Unknown features remain unknown. An observed HTTP response verifies only endpoint responsiveness. Return explicit authentication, permission, unsupported, timeout and data mismatch errors; never put credentials, response bodies or tokens in diagnostic messages.

The built-in `manual` adapter sends a single GET to the exact configured HTTP(S) endpoint. It follows no redirects, supplies no credentials, uses no proxy or persistent cookies, verifies TLS normally and bounds response data and time. It does not identify a manufacturer or infer a management API. Plain HTTP requires the profile's explicit acknowledgement. Numeric endpoints must be inside the currently authorized LAN subnet.

Management capabilities distinguish read, write, authentication, router administrator access, device OS/version, protocol and feature dependencies. A report may contain up to 64 capabilities, 32 schemas and 64 fields per schema. Expired evidence disables controls. Cache keys include the profile endpoint and credential reference, adapter, workspace/network, session generation and firmware. Refresh and context changes invalidate old results.

Settings support booleans, bounded integers, ports, text, numeric IP addresses, prefixes, choices, HTTPS endpoints and hardware addresses. Unknown fields and incorrect JSON types are rejected. Vendor constraints can restrict manufacturer, model and exact firmware versions; conditional, mutually exclusive and ordered range rules apply to the complete draft. Validation binds each draft to its router, authoritative schema/revision, capability report, firmware, profile, session and network. Defaults are draft values, not observed configuration.

The current distribution includes the generic endpoint adapter. Vendor management APIs, authentication sessions and configuration submission need providers and the corresponding approved operation workflow; generic HTTP reachability does not supply those features.
