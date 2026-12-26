# Service publication and recovery

Services lists native TCP listeners and bound UDP sockets. Process attribution may be restricted. The Local and LAN columns describe probe candidates and uncertainty; they do not claim a responding application or Internet ingress. Select one concrete local address, transport, port and source prefix scope before preparing a publication.

Publish and Close share immutable previews, fresh preflight, one-use approval, ordered execution, durable per-step journals and configuration readback. SQLite records an in-flight state before every mutation and commits verified ownership receipts before the next mutation. An interrupted or lost response is uncertain and is never retried automatically. Stop waits for the worker to settle; deleting workspaces or ownership records is disabled while a service workflow is active.

Close reads every owned resource and removes unchanged resources in reverse creation order. Modified or unidentified resources are preserved. Partial Publish recovery requires a new preview and approval, uses fresh device identity and state checks, then verifies the original state. A failed Close is continued using a fresh Close plan; automatic recovery does not reopen exposure. Configuration restoration cannot undo interrupted connections, client actions or DHCP leases already issued.

## Supported boundaries

- Host firewall publication uses the existing native Windows/Linux ownership contracts and current administrator rights. Rules match the selected port and explicit remote prefixes across host interfaces, rather than a process-specific filter. Effective policy can still be overridden by other filters. macOS firewall writes remain unsupported by the native adapter.
- Persistent router changes use the verified OpenWrt mutation contracts and documented API views. Unknown firmware, insufficient ACLs, short sessions, missing stable device identity, ambiguous zones, incomplete conflict inventories and unavailable authorized LAN scope block execution. No vendor management endpoint or login is guessed.
- Multi-router planning is vendor independent. Execution requires each hop to have a supported adapter, an authorized endpoint and a corroborated relationship. An address/subnet match alone remains inferred. Current OpenWrt reports do not supply every hardware relationship needed to confirm arbitrary physical chains.
- IPv6 publication is routed and requires an explicit IPv6 forwarding-firewall schema. The built-in OpenWrt IPv4 schema is not reused for IPv6. Missing upstream control or IPv6 contracts blocks automatic publication.
- Shared/private outer WAN, an unresolved upstream segment or a conflicting public-IP observation blocks automatic Internet publication. A public-address candidate is not an ingress test. The explicit HTTPS observer follows the OS route and is not proof of the selected NIC path.
- ipTIME has no verified model/firmware provider and remains unsupported, as agreed. Generic gateway mapping protocols do not establish vendor API support.

Physical router writes and disconnection recovery require owner-device validation. Local verification uses synthetic adapters and temporary databases; native CI reads and OS credential checks are separate from physical-router testing. Never treat a fixture result as hardware certification.

Address classification references the [IANA IPv4 registry](https://www.iana.org/assignments/iana-ipv4-special-registry/), [IANA IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry/) and [RFC 6598](https://www.rfc-editor.org/rfc/rfc6598). Classification is conservative, with explicit uncertainty about route selection and reachability.
