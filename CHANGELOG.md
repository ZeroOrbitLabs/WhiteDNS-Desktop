# Changelog

All notable changes to WhiteDNS Desktop (this fork) are documented here.

## desktop-v1.4.29 — 2026-12-28

- CottenMax verifying reset root-caused and fixed server-side: the fork client sends stream-admission descriptor v2 (expiry + nonce + replay cache), while the production Cotten server still ran the older ac8e86e build that only verifies v1, so it reset the authenticated probe stream before OPENED (`soar: stream reset by peer`). Download FEC was not the cause. The production Cotten server was rebuilt from this fork's engine source and deployed with backup/rollback; config and keys unchanged (key file ownership tightened to the service user, which the new build requires). No client protocol change and no silent downgrade: a CottenMax server must run a build matching this client's admission version, otherwise verifying fails with a bounded, clear error instead of endless retry.

Contributors: Muse (implementation, at the user's direction without external review for this release).

## desktop-v1.4.28 — 2026-12-28

- StormDNS engine removed completely: profile/settings engine choice, UI, TOML rendering, vendored `StormDNS/` source, vendor pin, build targets, and Storm-only settings fields. Reason: in this fork StormDNS was not a separate engine — it shared the MasterDNS client and protocol — and the official StormDNS server binary is an old plaintext build (87348df) that does not work with the current client without the Legacy server compatibility toggle. Keeping it only added maintenance surface and confusion; MasterDNS covers the same path. Saved StormDNS connection/settings profiles migrate to MasterDNS on load (including the internal listen address and MasterDNS duplication limits), and old `stormdns://` profile links still import as MasterDNS. MasterDNS, CottenDNS, and Soar are unchanged. This release also includes the unpublished 1.4.27 fixes below.

Contributors: Muse (implementation, at the user's direction without external review for this release).

## desktop-v1.4.27 — 2026-12-28

- CottenMax startup retry returns to the 1.4.23 pacing (backoff 1,2,4,8,8s) that recovered on lossy paths: an unconfirmed download FEC is no longer terminal on the first timeout, and the repeated-probe-reset threshold rises from 3 to 8, with intermittent errors no longer resetting the counters. The debug fixes stay: no endless retry (FEC terminal after 3 consecutive attempts, resets after 8), the typed FEC error with its actionable message, and no silent FEC downgrade.
- macOS VPN mode: elevation order returns to 1.4.23 — plain networksetup, then `sudo -n` with the installed helper, and only if sudo fails is the helper installed/repaired once with a password prompt. In 1.4.26 a health gate ran before sudo, so a helper from the previous build failed the check and asked for the password on every reopen. Helper persistence across disconnects, the validating wrapper, and the narrow sudoers rule stay; install payloads are base64-transferred and verified byte-for-byte after install.
- Master/Storm: no client change. The production Master/Storm servers were updated to the encrypted-downstream protocol (built from this fork's engine sources), so they now connect with the default settings and the Legacy server compatibility toggle stays off.

Contributors: Muse (implementation, at the user's direction without external review for this release).

## desktop-v1.4.26 — 2026-12-28

- CottenMax: a stream reset before OPENED is no longer misreported as download-FEC incompatibility; only a missing FEC echo reports that (typed error). Permanent startup failures (FEC never confirmed, or the authenticated probe stream reset three times in a row) now stop with a clear failed state and actionable message instead of retrying forever; transient failures keep retrying with backoff up to 32s. No silent FEC downgrade.
- macOS VPN mode: the proxy helper and its sudoers rule now stay installed across disconnects and app restarts, so the administrator password is asked only when the helper is first installed or needs repair (missing, wrong permissions, or content differs from this build — verified before every use). Same allowlisted networksetup commands; no wider permission.
- Master/Storm: new explicit "Legacy server compatibility" settings toggle (default off) for a server that has not been updated to the encrypted-downstream protocol, which previously made every resolver fail MTU probing with UPLOAD_MTU 0. Enabling it restores the historical key derivation and plaintext replies for that profile only — replies are then unauthenticated, so update the server and turn it off. MTU probe failures now log the specific reason (no-response, response-rejected, wrong type, code/size mismatch).

Contributors: Muse (implementation, at the user's direction without external review for this release).

## desktop-v1.4.25 — 2026-12-27

- Fresh independent debug of 1.4.24 (Claude Opus 5.6) found 0 critical, 2 high, 12 medium, 23 low; every finding was fixed and individually re-reviewed to GO by Opus 5.6.
- High fixes: profile test no longer takes over the system proxy / TUN route in VPN/TUN mode; VPN (mixed) system-proxy mode no longer leaves a pre-existing SOCKS proxy active outside the tunnel (GNOME/macOS/Windows).
- Desktop: backup-restore/scanner races, TUN elevation resume trust, proxy snapshot fail-closed, profile/settings locking while connected, import warnings (open DNS, default password, TLS skip-verify), deep-copy state returns, MTU clamp, SOCKS speed-test leak, LOG_TO_FILE rendering.
- Engines: packed-control receive cap (512) + inner-type allowlist in all three engines; Cotten legacy downstream methods 1/2 now HMAC-authenticated like Master/Storm (legacy method wire format changes; default AEAD methods 3/4/5 unchanged — a legacy-method peer must update together); invalid-cookie tracker buckets guesses together so all 256 cookie values share one rate-limit bucket; ARQ sndNxt race, fractional-second ticker panic, >255-byte HTTP proxy host, WhitednsTC name panic.
- Build/CI/docs: release dispatch on a tag cannot publish mismatched-version assets; version sources unified (package.json is the single source, consistency gate); 13-asset completeness check before attestation; package-mac honors requested platform; vendor pins hash-verified; Soar/MasterDNS package checks; NodeSource key fingerprint verified; no silent skips; XRAY_CORE_VERSION honored in Docker; DMG/zip consistency; AppImage license notices; download docs point at this fork's attested releases.
- Known residuals (unchanged): CottenMax label session binding not enforced server-side (expiry + replay cap), Soar handshake transcript lacks zone (upstream protocol change), 8-bit session cookie width (authenticity does not depend on it under AEAD).

Contributors: Muse (implementation), Claude Opus 5.6 (per-bug review, all GO).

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

## desktop-v1.4.22 — 2026-12-19

- Soar display fix and new shield logo across the app icons; BUGFIXED.md published; untested scan-capacity claims removed from the docs and the upstream-to-fork diff published. Linux AppImage packaging now uses a 512px app icon.

Contributors: Muse (implementation), Claude (review).

## desktop-v1.4.21 — 2026-12-19

- Soar startup unstarved: carrier switch and TCP-only fallback so session establishment no longer stalls behind an unresponsive carrier.

Contributors: Muse (implementation), Claude (review).

## desktop-v1.4.20 — 2026-12-19

- Soar: configured validated resolvers are tried first (before bundled seeds and system DNS) during session establishment, with visible `SOAR_DIAG` startup diagnostics (zone/counts, established/verified/suspended/inflight, failure summary) instead of a silent stall.

Contributors: Muse (implementation).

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
