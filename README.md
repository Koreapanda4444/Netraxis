# Netraxis

[English](README.md) | [한국어](README.ko.md)

A C++20 / Qt 6 desktop application for unified network and internet management.

Build with a C++20 compiler, CMake 3.24+, Ninja and Qt 6.4+ (Widgets, Network, SQL and SQLite driver; DBus on Linux):

```sh
cmake --preset release
cmake --build --preset release
```

Set `CMAKE_PREFIX_PATH` to your Qt installation if needed. Run `build/release/netraxis` on Linux, `build/release/netraxis.exe` on Windows or `build/release/netraxis.app` on macOS. The MSVC Qt package requires a developer shell on Windows.

## Features

- View the selected OS backend, process permissions and support for each operation.
- Inspect native interfaces, MAC addresses, IPv4/IPv6 prefixes, routes, DNS, sockets and traffic in dedicated tabs. Refresh and cancel collection without blocking the window.
- Observe Windows IP Helper/WLAN/Firewall, Linux rtnetlink/nl80211/nftables and macOS SystemConfiguration/CoreWLAN/libproc data with source and permission details.
- Refresh after native network changes; derive traffic rates from monotonic counter samples and mark counter resets.
- Distinguish unavailable, partial, unverified and stale observations. Local interface state does not verify internet or remote service reachability.
- Create, edit, disable and delete workspaces with descriptions and automatic or manual recognition policies. Duplicate names are checked after Unicode normalization and case folding.
- Remember observed networks using SSID/BSSID, gateway MAC/IP, DHCP server and subnet evidence. Inspect match scores and reasons; weak, conflicting or overlapping matches require an explicit choice.
- Suspend workspace selection during network changes and expire stale observations. Manual choices are bound to the observed connection and never approve network configuration changes.
- Register router/device profiles, link them to multiple workspaces and inspect connection/selection history. Forgetting a network removes its recognition profile; history follows the observation retention policy.
- Authorize one directly connected LAN subnet for ten minutes, with bounded passive ARP/NDP and local DHCP observations. Browse, sort and filter durable device profiles, aliases, categories, favorites and address history. Network changes revoke observation consent and discard pending results.
- Check one recently observed device with one source-bound native echo. No reply remains inconclusive; saved reservations and cached leases never prove that a client is online. LAN snapshots and reachability history follow retention and workspace deletion.
- Inspect current Wi-Fi SSID/BSSID, reported frequency/channel, signal and native link rates. AP identity and mesh membership require explicit device reports. Router DHCP lease and reservation models remain separate from this computer’s DHCP settings.
- Inspect linked routers, adapter protocol, reported identity, read/write capabilities, prerequisites and evidence. Diagnose only a configured endpoint in the authorized LAN scope; expire capability caches after profile, network, session or firmware changes.
- Enroll multiple routers with workspace links, accounts, reconnect preferences and explicit HTTP/TLS policies. Log in, log out, forget saved passwords, and inspect session expiry and last synchronization. Credentials use Windows user-scoped DPAPI, Linux Secret Service or macOS Keychain; session tokens remain in memory. Automatic reauthentication is bounded and requires the same approved HTTPS identity and network.
- Load trusted native router adapters and render typed, vendor-bound settings drafts from their verified schemas. The built-in generic adapter verifies endpoint response only; it does not authenticate or infer vendor management features. See [router adapters](docs/router-adapters.md).
- Retain observation history by age and storage budget while preserving saved profiles. Run cleanup manually or every 15 minutes.
- Delete saved network data and migration backups after an explicit confirmation.
- Configure task concurrency, operation timeouts, retention and event log level; check application storage from Diagnostics.

## Platform support

| Platform | Native observations | Guarded backend configuration |
| --- | --- | --- |
| Windows | Interfaces, addresses, routes, DNS, DHCP client data, neighbors, current Wi-Fi, TCP/UDP ownership, firewall profiles/rules, counters | Permanent manual addresses, active manual routes/metrics, IPv4 DNS overrides, Netraxis-owned firewall rules |
| Linux | Interfaces, addresses, routes/policy, resolver state, service ownership, neighbors, current Wi-Fi, permitted process sockets, nftables inventory, counters | Permanent static addresses/main-table routes on unmanaged interfaces; active IPv4 DNS through NetworkManager 1.42+; atomic replacement of Netraxis-owned nftables tables |
| macOS | Interfaces, addresses, routes, network services, service/global DNS, proxy, permitted ARP/NDP caches and process sockets, current Wi-Fi, 64-bit counters | Existing manual IPv4 and custom DNS settings on a current Ethernet/Wi-Fi service UUID; Keychain credential provider |

Configuration APIs capture restorable state, require separate approval for change and recovery, reject stale plans and report recovery failure. System network writes require administrator permission; the application never elevates itself. These backend operations are not yet exposed as editing controls in the shared status page. Windows and Linux address/route operations change active state rather than promising persistent profiles. macOS uses locked SystemConfiguration preferences and commits supported changes persistently.

Linux respects NetworkManager, systemd-networkd and other detected owners. Its firewall subset accepts at most 128 rules per owned table, one local port and one peer prefix per rule, and names up to 48 UTF-8 bytes. Modified or unsupported owned expressions are rejected; other firewall tables are preserved. Firewall inventory may require CAP_NET_ADMIN. macOS does not manage Application Firewall, PF, VPN providers or arbitrary route changes. NetworkExtension VPN work also requires the appropriate signing, entitlement and user approval.

Wi-Fi identifiers may be redacted by OS privacy policy. An unavailable association is shown as unknown; no active Wi-Fi scan or location permission request runs automatically. Socket inventories cover permitted processes and can be partial. DNS values describe OS configuration/state, not a captured DNS transaction. Missing DHCP lease times stay unreported. Traffic rates need two samples; they are not an internet speed test. A successful read may legitimately contain no records.

## Local data

Settings, the SQLite database and bounded event logs use Qt's per-user application data directory. Logs accept fixed event identifiers and error codes, not arbitrary user content. Device records store credential references rather than passwords or tokens. Linux Secret Service access fails without unlocking or prompting when the service or collection is unavailable. Windows protects each vault item with user-scoped DPAPI and stores only encrypted bytes. The macOS provider uses non-synchronizing, device-bound Keychain entries available while unlocked; it fails without prompting if access is blocked. Secret byte owners are move-only and wipe their buffers on destruction. No plaintext credential fallback is used.

SQLite uses WAL, foreign keys, schema validation and private migration backups. Cleanup uses secure deletion, WAL truncation and compaction. It cannot guarantee erasure from physical media or independent system backups. The storage budget applies to observation records; saved profiles are preserved.

Workspace recognition uses only fresh running physical interfaces with observed default gateways. VPN, loopback and virtual interfaces are excluded; simultaneous physical connections can require a manual choice. Scores are deterministic heuristics, not authentication or probabilities. Missing OS data remains unavailable and can prevent automatic recognition. Only a confirmed workspace receives association history; stale or ambiguous observations are not silently assigned.

Backend operations are serialized per coordinator. Cancellation and deadlines are cooperative: synchronous native calls run outside the UI thread and cannot be forcibly interrupted.

`--platform-report` prints a read-only JSON report with per-section counts, sources, permission limits and errors. It exits with a nonzero code if interface inventory is unavailable. CI builds and launches the app on Windows, Linux and macOS and checks real interface, route, DNS and counter reads. Hardware Wi-Fi, credential access and privileged network changes require verification on a suitable host; CI does not change runner networking or read user credentials.

`--credential-check` creates, reads, updates and removes one synthetic vault item. CI requires this check to succeed on Windows; headless Linux/macOS may report unavailable. No user credentials are inspected. Router profile/workspace deletion requires removing referenced saved router passwords first.

## Standard gateway mappings

Routers shows the current native default gateway and local source address separately from internet reachability. The gateway mapping tab requires the numeric address of that gateway and a current authorized LAN scope. Discovery sends one TTL-1 SSDP request from the selected interface, accepts replies only from the selected gateway, and reads same-gateway IGD description/action documents. It does not follow arbitrary description hosts or redirects.

UPnP IGD reads up to 128 mappings and marks a capped inventory as partial. Create checks that the external port is free, adds a finite mapping to this computer, and reads it back. Renew/delete require this session's ownership ID, exact target, ports and description; deletion is read back. Other rules remain read only. IGD does not provide atomic compare-and-swap, so concurrent router-side changes remain a limitation.

PCP and NAT-PMP use bounded, source-bound gateway datagrams. They report grants, lifetimes, errors and server epochs; neither enumerates all mappings or independently proves external reachability. PCP MAP responses must match the nonce, protocol and internal port. Renewal checks the gateway epoch before sending a mutation. A reset stops renewal instead of recreating a mapping silently.

Protocol selection is explicit; there is no automatic fallback. Only IPv4 mappings for this computer, TCP/UDP, explicit nonzero ports and finite requested lifetimes of 60–86400 seconds are supported. Permanent UPnP leases, third-party mappings and restart recovery of PCP nonces are unsupported. Optional renewal runs halfway through a lease only while this application session and authorized context remain current. Closing the app, switching routers/networks or deleting local data does not remove a router-side lease; it may remain until expiration. Ownership IDs and operation digests are recorded durably; control nonces and active lease handles remain in memory. Uncertain operations are retained and matching create requests are blocked rather than retried.

## OpenWrt device reports

Select the built-in OpenWrt adapter and configure the exact uhttpd ubus URL. Authentication uses `session.login`; session ACLs and installed methods gate access. Reads include `system.board/info`, interface runtime/routes, public UCI network/DNS, DHCP pools/reservations, optional `luci-rpc.getDHCPLeases`, firewall zones/redirects/rules and wireless settings with secret options excluded. These are separate views of runtime state and persistent configuration. A lease never proves that a client is online, and a model/board name is not a stable device identifier. Missing API modules, ACL denials and incompatible reply contracts remain unavailable; there is no SSH, shell, file scraping or alternate-endpoint fallback. Physical-router behavior is unverified.

Guarded UCI forms support reservations, interface DNS overrides, port forwards, a constrained IPv4 firewall rule subset, AP SSID/client isolation/hidden state, radio enabled state and binding an existing guest network with rejecting policies. Writes require stable 22.03.x, 23.05.x or 24.10.x identity, the installed change/rollback APIs and their advertised argument types, required ACLs and supported response contracts. This is an API compatibility boundary, not a hardware-tested model list. Snapshots and other releases remain read only.

Previews capture the current configuration digest and public before/patch values. Plans expire after two minutes and are consumed once; another session, changed configuration, other staged UCI changes or insufficient session lifetime rejects the apply. Changes use `uci.apply` with a 90-second rollback window. The app confirms only after UCI readback and, for Wi-Fi, matching wireless runtime fields. A timeout, cancellation, lost confirmation or mismatch remains uncertain and blocks further applies. The device-data tab can check original configuration digests after 100 seconds and mark observed rollback as reverted without sending another mutation. Unknown outcomes remain unresolved; neither rollback timing nor traffic effectiveness has been verified on hardware.

Existing reservations, forwards and firewall rules are read only. Only sections this application session created and verified may be updated/deleted, and externally modified owned sections are refused. Other sections and unspecified options are preserved. DNS changes affect reported existing interfaces. SSID editing is limited to existing AP interfaces; station credentials, encryption keys, channels and new guest topology are unsupported. Guest binding reuses a reported existing static network and rejecting zone policies, refuses explicit guest forwarding in this subset, and does not claim a complete firewall isolation audit. Wireless options must be exposed by the installed runtime API for readback. UCI has no atomic multi-client compare-and-swap; concurrent external configuration changes remain a limitation.

## ipTIME support matrix

The built-in ipTIME entry ships with **zero verified model/firmware providers**. Authentication, WAN/LAN/device state, DHCP/leases, port mapping inventory and mapping writes are all explicitly unsupported. Its diagnostic checks the local support catalog only and issues no device request. The UI lists missing API documentation, owner-device validation and test dates rather than inventing support. Operator-supplied model/firmware labels are marked unverified and cannot authorize a provider. Future evidence contracts require exact device-reported model, firmware and API revision, documentation, dated test evidence and dependent authentication/inventory checks; no untrusted evidence file can enable an implementation.

Unsupported built-in authentication providers reject login before a password dialog, vault access or HTTP preflight. Explicit HTTP OpenWrt login requires both HTTP management and credential transmission acknowledgements and uses an unsaved password for that session. Saved password reuse requires the approved HTTPS identity. Native gateway observations and separately selected UPnP/PCP/NAT-PMP providers do not establish ipTIME vendor API support. No ipTIME management paths, login flows or HTML scraping are guessed. Model-specific support remains unavailable until verified documentation and device evidence are supplied.

Router aliases appear beside profile names. Last successful synchronization timestamps are retained as profile history across restarts. Updating this history does not refresh or invalidate capability evidence; authentication and network changes still invalidate cached capabilities and session tokens remain in memory.

## Topology, services and safe changes

Topology shows native host/interface/gateway facts, registered routers, observed devices and Wi-Fi associations, with selectable nodes and edges, provenance, uncertainty, route analysis and saved snapshots. Public-IP observation contacts only an explicitly entered HTTPS endpoint. Inferred relationships are never promoted to confirmed multi-NAT links solely by matching addresses.

Services inventories native listeners, analyzes Local/LAN candidates and prepares explicit Publish/Close previews. Supported changes pass through one-use approval, current preflight, durable mutation journals, owned-resource readback and reviewed recovery. See [Service workflows and supported boundaries](docs/ServiceWorkflows.md) before operating on a real network.

Diagnostics adds bounded DNS/TCP/UDP/ICMP checks, dependency-aware skip reasons, evidence-backed findings, workspace history and editable network assertions. It also supports unsaved offline/local sessions. Run `netraxis --verification-check` for a synthetic, loopback-only self-check. [Verification methods and limits](docs/Verification.md) distinguish recorded observations from application readiness, LAN clients and independent external ingress.
