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

A router call carries a linked workspace, the current network context and a time-limited LAN permit. Probe only the explicitly configured router inside that subnet using documented, bounded operations. Honor `TaskContext` cancellation and deadlines. Do not enumerate addresses, ports, credentials or undocumented paths. Configuration writes require an approved change workflow. The built-in OpenWrt forms create an expiring preview and submit a one-use approval to `write()` only after explicit review. Other providers remain draft-only in the shared UI.

Probe reports contain identity, capabilities, prerequisites, schemas and observation times. Device identity and management capabilities require evidence attributed to that router. Unknown features remain unknown. An observed HTTP response verifies only endpoint responsiveness. Return explicit authentication, permission, unsupported, timeout and data mismatch errors; never put credentials, response bodies or tokens in diagnostic messages.

The built-in `manual` adapter sends a single GET to the exact configured HTTP(S) endpoint. It follows no redirects, supplies no credentials, uses no proxy or persistent cookies, verifies TLS normally and bounds response data and time. It does not identify a manufacturer or infer a management API. Plain HTTP requires the profile's explicit acknowledgement. Numeric endpoints must be inside the currently authorized LAN subnet.

Management capabilities distinguish read, write, authentication, router administrator access, device OS/version, protocol and feature dependencies. A report may contain up to 64 capabilities, 32 schemas and 64 fields per schema. Expired evidence disables controls. Cache keys include the profile endpoint and credential reference, adapter, workspace/network, session generation and firmware. Refresh and context changes invalidate old results.

Settings support booleans, bounded integers, ports, text, numeric IP addresses, prefixes, choices, HTTPS endpoints and hardware addresses. Unknown fields and incorrect JSON types are rejected. Vendor constraints can restrict manufacturer, model and exact firmware versions; conditional, mutually exclusive and ordered range rules apply to the complete draft. Validation binds each draft to its router, authoritative schema/revision, capability report, firmware, profile, session and network. Defaults are draft values, not observed configuration.

The distribution includes `manual`, `openwrt` and an explicitly unsupported `iptime` catalog entry. OpenWrt uses authenticated uhttpd/rpcd/ubus at the exact configured URL, ACLs and installed method contracts. Its constrained UCI workflow requires stable 22.03.x, 23.05.x or 24.10.x firmware, advertised parameter types for the required UCI methods (including boolean rollback, numeric timeout and session-bound confirmation), and verified readback with server-side rollback. Missing or incompatible argument contracts disable all UCI changes. See the README for scope and hardware verification limits. ipTIME has no verified model/firmware provider; the capability matrix disables authentication, reads and writes without issuing vendor requests. Operator model hints do not identify a device or activate support.

Providers that cannot authenticate can additionally implement `IRouterAuthenticationContract`. The host checks this optional contract before asking for a password, accessing the OS vault or sending HTTP preflight. A successful authentication returns a bounded in-memory session token and reported permission scopes. Session expiry, rejected credentials and per-operation permission denial are separate states. Saved passwords require the approved HTTPS peer and network; HTTP authentication requires both explicit management and credential-transmission acknowledgements and remains unsaved. Providers must use `RouterHttpClient` or equivalent normal TLS validation, scoped DNS resolution, response bounds and redirect rejection. Never ignore SSL errors or persist session secrets.

UPnP IGD, PCP and NAT-PMP use `IPortMappingProvider` rather than vendor credentials. A native default-gateway observation binds the selected interface and local source address. Explicit protocol selection, finite leases, ownership, scoped discovery and uncertainty records constrain changes. These protocols do not establish a vendor model, authenticate an ipTIME API or prove external service reachability. In-flight and uncertain operation records survive cleanup; writes are never retried blindly.

Synchronization timestamps are profile history. Updating a timestamp does not renew capability evidence or change session authorization. Network, firmware, trust, account and session changes still invalidate applicable caches.

## Protocol sources

The implementation follows the primary interfaces in [uhttpd ubus](https://github.com/openwrt/uhttpd/blob/master/ubus.c), [rpcd sessions](https://github.com/openwrt/rpcd/blob/master/session.c), [rpcd UCI apply/confirm/rollback](https://github.com/openwrt/rpcd/blob/master/uci.c) and [rpcd-mod-luci DHCP reports](https://github.com/openwrt/luci/blob/master/libs/rpcd-mod-luci/src/luci.c). PCP and NAT-PMP packet layouts follow [RFC 6887](https://www.rfc-editor.org/rfc/rfc6887) and [RFC 6886](https://www.rfc-editor.org/rfc/rfc6886). API source compatibility and offline protocol fixtures do not replace physical-device validation.
