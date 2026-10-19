# Third-party sources

No code from `Csontikka/esp32-tailscale-subnet-router` was used.

| Source | Pinned revision | Local subset | License |
| --- | --- | --- | --- |
| https://github.com/CamM2325/microlink | `216da3300f0493b0860247d43f7af5ce29df63a5` | `components/microlink` and its bundled `wireguard_lwip` | MIT; nested files retain their own notices |
| https://github.com/DaveGamble/cJSON | v1.7.19, `c859b25da02955fef659d658b8f324b5cde87be3` | `components/json` | MIT |

All dependencies are vendored; no component-manager or configure-time network download is required. License texts are retained inside each component, including WireGuard and X25519 notices.

Local MicroLink changes:

- Select only the Wi-Fi protocol sources; remove cellular, network switching, HTTP UI, TCP/UDP application wrappers and zero-copy implementations from the source subset.
- Port Noise ChaCha20-Poly1305 to PSA Crypto for IDF 6.1 / mbedTLS 4 and enable the required algorithm.
- Require DERP certificate validation; retrieve the current coordination server key over verified HTTPS before the Noise handshake.
- Consume HTTP upgrade leftovers and authenticate/reassemble EarlyNoise records without skipping unauthenticated frames.
- Insert local `Hostinfo.RoutableIPs` in every applicable request, with reliable policy update retries.
- Apply bounded, default-deny IPv4 ACL and route policy to authenticated WG packets before lwIP NAPT; reject IPv6 and inbound fragments, clamp TCP MSS.
- Reassemble streaming HTTP/2 and little-endian-length-prefixed map messages; preserve partial frames.
- Handle numeric peer removals and full peer-list replacement; fail closed and refetch on unsupported patch updates. Do not trust cached peers at boot.
- Validate persistent private-key lengths, recompute public keys, and fail initialization on storage errors.
- Reject denied/invalid registration, check the SNTP clock for node-key expiration, release DERP TLS allocations between retries and complete partial DERP headers.
- Register WG with `netif_add`, protect raw lwIP operations with core locks, post input to the TCP/IP thread, enable NAPT and enforce reply policy.
- Keep WG private state in a dedicated lwIP client-data slot (`CONFIG_LWIP_NUM_NETIF_CLIENT_DATA=1`); leave the raw netif's `state` NULL for ESP-NETIF callbacks. Pass init parameters explicitly and initialize WG inside the `netif_add` callback, after lwIP resets output, MTU and client data.
- Lock the TCP/IP core around DISCO-triggered direct handshakes and periodic DERP fallback, including one-shot peer activation changes. Assert the lock at the raw UDP output callback.
- Use the SNTP wall clock for reboot-safe WireGuard TAI64N timestamps.
- Add forced DERP mode, clear stale direct endpoints on fallback, reduce control queue capacity and disable unconditional protocol debug prints.
- Unify MicroLink and WireGuard peer capacities under `CONFIG_ML_MAX_PEERS` (default 32). Fix runtime DERP mode updates in Wi-Fi builds; suppress UDP discovery/receive and withdraw direct endpoint advertisements in forced DERP mode.
- Request a complete snapshot when starting a new streaming map session after clearing ACL state. Expose session and packet counters for serial diagnostics.
- Pin the home DERP region from application configuration in all PreferredDERP announcements and connections. Retain that region ahead of map truncation, honor address/port overrides, preserve TLS hostname validation, and expose the actual connected endpoint. Synchronize map replacement and connection snapshots with a mutex; retry failures without silently choosing another region.
- Apply bounded endpoint/DERP peer patches without replacing WireGuard sessions or clearing ACLs; ignore informational status changes. Identity, expiry and unknown changes still force an authoritative refetch. Clear stale UDP endpoints while probing replacements.
- Run synchronous TLS certificate handshakes at idle task priority so the idle watchdog can run during long ECC verification; restore normal task priority afterward. TLS verification and watchdog settings remain enabled.
- Reassemble data-phase DERP frames across arbitrary TLS chunks with a bounded parser; keep TX progressing during partial reads and handle EOF as a disconnect. Coalesce DERP frame headers and bodies into TLS writes, enable TCP_NODELAY, and balance RX/TX batches. Use a 64-entry TX queue with PSRAM packets and expose evictions. Rate-limit disconnected-output logs.
- Route replies over the most recently authenticated transport path, including DERP, instead of retaining stale UDP endpoints. Check replay before roaming or promoting a next keypair, including keepalives; reacquire the keypair after promotion. Out-of-order packets and cookie responses do not move the transport endpoint.
- Cache the NaCl DISCO shared key once per peer/key update instead of repeating X25519 for every ping, pong, and CallMeMaybe. Ignore unknown DISCO keys before decryption; clear cached material on removal. Bound peer-update and RX batches so startup and discovery traffic let the idle task run.
- Use GCC 15 `nonstring` attributes for deliberately non-terminated cryptographic constants.

`main/`, `components/router_policy/`, build configuration and tests are the application-specific implementation. They do not replace or independently audit the vendored cryptographic algorithms.
