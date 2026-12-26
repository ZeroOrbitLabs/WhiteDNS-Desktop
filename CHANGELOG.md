# Changelog

All notable changes to WhiteDNS Desktop (this fork) are documented here.

## desktop-v1.4.24 — 2026-12-26

- Release assets now carry GitHub artifact attestation (build provenance, Sigstore) created in the publish job with least-privilege permissions; verify with `gh attestation verify` (see README "Verifying a download"). Attestation proves publisher/build origin; it is not Apple notarization or Windows code signing, and older releases do not verify.
- ACK residual in the RTO window fixed in all three engines: an ACK is accepted only for data/control actually dequeued for transmission (`Transmitted`), so a forged ACK can no longer silently drop unsent data after a failed enqueue/requeue. Local receiver state only; no wire/protocol change, production server compatibility unchanged.
- Honest counts: the 1.4.23 audit fixed 49 of 54 findings fully and 5 partially; BUGFIXED/CHANGELOG wording corrected (see the 1.4.23 entry).
- Android (WhitednsTC, not part of the desktop release): fixed a 1.4.23 regression that made the app uncompilable (missing tunnelengine AAR dependency), added a fail-fast AAR check and a Linux AAR build script; sources compile and unit tests pass with a real toolchain, while the Gradle build itself could not run in the build sandbox (documented in WhitednsTC/README.md).

Contributors: Muse (implementation), Claude Opus 5.6 + Claude Sonnet 5.6 (review, both GO).

## desktop-v1.4.23 — 2026-12-26

- Full fresh audit of every layer (54 confirmed findings: 49 fully fixed, 5 partially fixed with the residuals below, plus 6 suspected items investigated and fixed) across engines, desktop, build/CI, Soar and Android, each category reviewed to explicit approval by Claude Opus 5.6. Highlights: AEAD (method 5) is now the default everywhere and Cotten auto-detect never downgrades below the configured class; Master/Storm downstream is encrypted+authenticated via negotiated flag (client+server must update together); SSRF, replay, rate-limit, fragment/MLQ/queue caps, parser hardening; desktop Connected requires tunnel proof, managed-path-only deletion/helper execution, single-instance lock, log redaction wired, TUN bypass /32 only; Xray/linuxdeploy/Gradle downloads checksum-pinned, CI actions SHA-pinned with least-privilege tokens.
- Known residuals: 8-bit session cookie width (needs separate protocol negotiation; authenticity no longer depends on it under AEAD), Soar zone-in-transcript (upstream protocol break), CottenMax label session binding not enforced server-side (mitigated by expiry+replay cap), Soar SOCKS unauthenticated but forced to loopback with an explicit warning, and a small ACK residual in the RTO window after a failed dequeue (open in 1.4.23, fixed in 1.4.24).

Contributors: Muse (implementation), Claude (review).

## desktop-v1.4.19 — 2026-12-19

- Soar v0.2.6 startup fix only (no other engine changed): startup HTTPS verification now races three parallel streams over the tunnel and retries once within the same dial budget (a stalled first round gets half the budget), emitting live session progress instead of freezing at "Starting Soar" on a single stalled stream. SOCKS still opens only after verified HTTPS.

Contributors: Muse (implementation), Claude (review, final verdict GO).

## desktop-v1.4.18 — 2026-12-19

- StormDNS embedded engine and production server updated to latest upstream commit `a9a8e92a51f08c3030d7a1656cafd3bf07c9903b` (2026-10-23). Local WhiteDNS patches preserved through a three-way merge (5 conflict files resolved keeping local prepared-domain cache, resolver classification/runtime state, scanner and stream-admission logic); upstream NS/CNAME/SRV/RANDOM/AUTO tunnel query types included. Sidebar shows StormDNS `a9a8e92a51f0`.

Contributors: Muse (implementation), Claude (review).

## desktop-v1.4.17 — 2026-12-19

- MasterDnsVPN embedded engine updated to the production server commit `7198b45b86c7def2e226e41bcca3eca8ca2ea502`. Local WhiteDNS logic was extracted into `whitedns_*.go` files; upstream FastStart is disabled by default behind `WHITEDNS_MASTER_FAST_START` so the prior early-MTU fix logic is preserved exactly.
- Sidebar now shows exact embedded engine commits matching the server: CottenDNS `ac8e86ed83a5`, StormDNS `87348df5b11f`, MasterDnsVPN `7198b45b86c7`, Soar `v0.2.6`.
- CottenDNS round-trip display fix (1.4.16) verified for Proxy, VPN and TUN modes.

Contributors: Muse (implementation), Claude (review).

## desktop-v1.4.16 — 2026-12-19

- Fixed the round-trip chart showing 100% loss / Retrying and the Google ping failing with "no acceptable authentication methods" while the tunnel carried real traffic. Root cause: the internal probe read the selected profile's raw SOCKS auth fields, but the local mixed inbound is built from effective runtime settings (for CottenDNS, auth comes from the CottenDNS options), so the probe offered no-auth to a password inbound and SOCKS negotiation failed. The probe now derives effective CottenDNS settings; StormDNS/MasterDnsVPN probe behavior is unchanged. Display-only; no connection, engine, StormDNS or MasterDnsVPN logic changed.

Contributors: Muse (implementation).

## desktop-v1.4.15 — 2026-12-19

- Aligned the embedded CottenDNS core with the production server revision `v2026.11.04.181141-ac8e86e` (commit `ac8e86ed83a5006ab320468daaebe759d9574da6`), replacing the app-engine line `750670318c21ee90ae9fc50e67f44c620053f7ba`. Both lines share the same base fixes; the app line additionally carried newer CottenMax traffic-profile/FEC/large-pool changes that the server binary does not include, which is the suspected cause of 100% loss after connecting with large resolver pools. Local 1.4.14 diagnostics (live MTU resolver state, counts format) are retained. StormDNS source is aligned with the production server commit `87348df5b11f9e490262a713ca268734007af44f` (docs/install-script delta only, local patches rebased with zero conflicts, `vendor/stormdns.json` added). MasterDnsVPN is NOT aligned in this release: rebasing local patches onto server commit `7198b45b86c7` conflicts in balancer.go (15), mtu.go (11), config/client.go (4) and 4 more files because upstream FastStart/pool-lifecycle overlaps local fixes; `vendor/masterdns.json` records the exact state for a dedicated reviewed merge.

Contributors: Muse (implementation).

## desktop-v1.4.14 — 2026-12-18

- Fixed the main page showing 0 valid resolvers while CottenDNS MTU testing had already found valid ones: the counter now uses live MTU progress, CottenDNS emits resolver state during the scan (counts format, real standby/backup list), and empty heartbeats no longer erase a known pool.
- Fixed Soar log spam (`WD_RESOLVERS active=- standby=- valid=-` every second): telemetry is deduplicated with a 30s heartbeat, reports true counts with a capped sample, and machine `WD_*` lines no longer flood the user log.
- Fixed connections hanging forever at session 90%: startup now has a progress-aware deadline and fails visibly with a domain/key/server hint instead of an unbounded session-init retry wait; `SOAR_ERROR` is surfaced fast.

Contributors: Muse (implementation) and Claude (independent review).

## desktop-v1.4.13 — 2026-12-18

- Fixed MasterDNS and StormDNS connected scans building every domain x resolver connection in RAM: both are now chunked with cumulative progress.
- Fixed the universal macOS CI verify step failing with a missing `cottendns-client-darwin-amd64` helper, and hardened the helper backup/restore so stale files cannot leak into verification.
- Single universal macOS build: one unsigned universal DMG (Apple Silicon + Intel) instead of separate per-architecture builds, with `SHA256SUMS.txt` published alongside for download verification.

Contributors: Muse (implementation) and Claude (independent review, GO verdict).
