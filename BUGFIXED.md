# Bug fixes in this fork

All bugs fixed in the ZeroOrbitLabs WhiteDNS Desktop fork, newest first.

## 1.4.29
- CottenMax verifying `stream reset by peer` root-caused: admission descriptor version mismatch (client v2 vs production server ac8e86e v1), not download FEC. Fixed by rebuilding the production Cotten server from this fork's engine source and deploying it with backup/rollback; config/keys unchanged, key-file ownership tightened to the service user as the new build requires. No client downgrade path added.

## 1.4.28
- StormDNS engine removed (not a bug fix, a deliberate removal): it was not a separate engine in this fork — it shared the MasterDNS client and protocol — and the official StormDNS server binary is an old plaintext build that needs the Legacy compatibility toggle with the current client, so keeping it only added maintenance surface and confusion while MasterDNS covers the same path. Saved StormDNS profiles and `stormdns://` links migrate to MasterDNS automatically. Includes the unpublished 1.4.27 fixes below.

## 1.4.27
- CottenMax verifying/retry and macOS VPN password-on-every-reopen (both still present in 1.4.26) fixed by returning the connection/elevation logic to the 1.4.23 behaviour without reintroducing any debug finding: 1.4.23 backoff pacing and thresholds with the bounded terminal state and typed FEC error kept; sudo-first elevation with install/repair only after sudo fails, helper persistence and narrow sudoers kept. Master/Storm needed no client change: the production servers were updated to the encrypted-downstream protocol, so the default settings connect and the Legacy toggle stays off.

## 1.4.26
- Three live bugs fixed: CottenMax endless verifying retry with misleading FEC error (typed FEC error, terminal state after repeated probe resets, no silent downgrade); macOS VPN password on every reopen (proxy helper now persists, password only on install/repair after integrity check); Master/Storm all resolvers rejected UPLOAD_MTU 0 against a pre-encrypted-downstream server (explicit default-off Legacy server compatibility toggle + specific MTU probe failure reasons in logs).

## 1.4.25
- Fresh debug of 1.4.24: 0 critical, 2 high, 12 medium, 23 low — all fixed, each fix individually GO-reviewed by Claude Opus 5.6. High: profile test took over system proxy/TUN route in VPN/TUN mode; VPN mixed mode left a pre-existing SOCKS proxy active outside the tunnel. See the CHANGELOG desktop-v1.4.25 entry for the full list and the unchanged residuals (CottenMax session binding, Soar zone, 8-bit cookie).

## 1.4.24
- ACK/RTO residual from 1.4.23 fixed in MasterDnsVPN, StormDNS and CottenDNS: ACKs are accepted only for packets actually dequeued for transmission, including tracked control and the terminal waitingAck packet; regression test `TestReceiveAckIgnoresUnsentDataAfterRTORequeue` in each engine. No wire change.
- Release binaries now have GitHub artifact attestation (build provenance) in addition to SHA256SUMS; see README verification steps. Not OS code signing/notarization.
- WhitednsTC (Android test app, not in the desktop release): restored the tunnelengine AAR dependency removed in 1.4.23 (app did not compile), fail-fast check with build instructions, Linux AAR script; compile + unit test verified with a real toolchain, Gradle run itself blocked in the sandbox (see WhitednsTC/README.md).

## 1.4.23
- 49 of 54 confirmed audit findings fully fixed (1 critical, 8 high, 32 medium, 8 low; the audit found 1 critical, 9 high, 33 medium, 11 low), 5 partially fixed with the residuals below, plus 6 suspected items investigated and fixed; see the CHANGELOG desktop-v1.4.23 entry. Residuals: session cookie stays 8-bit (width unchanged, needs protocol negotiation; authenticity no longer depends on it under AEAD); Soar handshake transcript lacks zone (upstream protocol change); CottenMax label session binding is not enforced server-side (the server does not see the real session; mitigated by 5-minute expiry and a replay cap of 4); Soar SOCKS stays unauthenticated, forced to loopback with an explicit warning (requiring auth would break the current connection); ACK of unsent data is clamped/rejected, but a small residual in the RTO window after a failed dequeue stayed open in 1.4.23 and is fixed in 1.4.24.

## 1.4.22
- Soar display: loss no longer shows 0% when probes are actually failing (overlapping display probes for Soar's slower tunnel, one-decimal loss), and ping / country-server no longer stay empty (longer display-probe budget and automatic country retry for Soar). Display only; no connection logic changed.
- New app logo: official WhiteDNS globe inside a modern shield.

## 1.4.21
- Soar startup with large resolver profiles: initial paths 8 to 32, discovery parallelism floor until the session is established, TXT to AAAA carrier switch after three silent losses, one UDP/auto retry within the 90s budget when TCP-only fails, and `SOAR_DIAG` now reports answers/auth_fail/rcodes.

## 1.4.20
- Soar resolver ordering: profile resolvers first, then seeds, system DNS last (previously only the first 8 of 910 profile resolvers were initial paths and the rest queued behind untested seeds, burning the 90s startup budget). Added `SOAR_DIAG` diagnostic log lines in the UI.

## 1.4.19
- Soar startup freeze on "Starting Soar": three parallel HTTPS verification streams race, one retry within the same dial budget, live progress, SOCKS only after verified HTTPS.

## 1.4.18
- StormDNS updated to latest upstream `a9a8e92a51f0` in app and server, local logic preserved.

## 1.4.17
- Cotten round-trip display showed 100% loss while connected: the probe now uses the effective SOCKS settings in Proxy, VPN and TUN modes.
- MasterDnsVPN updated to server commit `7198b45b86c7`, local logic preserved, FastStart default-off.
- Exact engine commits shown in the app sidebar.

## 1.4.15
- CottenDNS and StormDNS engines updated to the exact production server revisions, prior fix logic untouched.

## 1.4.14
- CottenDNS home showed 0 valid resolvers during MTU scan: live counter fixed.
- Soar log spam deduplicated with a 30s heartbeat.
- Session hang at 90% now has a deadline and a clear failure hint.
- Soar probeResolver waited for session establishment before dial while sessions are lazy: wait removed.
- Windows dedup file handles closed/deleted on all terminal scan paths.

## 1.4.13
- MasterDNS/StormDNS connected scans chunked instead of building everything in RAM.
- Single universal macOS build with SHA256SUMS.

## Earlier fork work (1.2.5 - 1.4.13)
- CottenDNS probe NXDOMAIN fix vendored (1.2.5).
- Soar tunneling and full subscriptions added; Soar controls/exports kept separate; license packaging completed (1.3.0/1.3.1).
- Exact dependency pins preserved when bumping app version; resolver dataset notices completed.
- CottenMax beta core, UI, UDP/TCP resolver scans, live scan paths and tunnel-readiness verification.
- Selected DNS resolver lists kept intact; actual Desktop build version stamped.
- CottenMax startup recovery after transient DNS outages.
- Desktop proxy startup cancellation and serialized startup/teardown.
- Native Soar resolver scanning; CottenDNS engine preserved when importing explicit profile links.
- CottenMax resolver recovery and optional download FEC (1.4.4); handshakes fitted to panel account domains.
- Verified proxy country display with lookup retries.
- Profile import fixes, duplicate cleanup and dark mode fixes (1.4.7); configurable CottenMax Low/Full profiles.
- Dashboard redesign, VPN/TUN setup and diagnostics improvements (1.4.9).
- CottenDNS connection fixes (1.4.10); embedded Soar engine updated to v0.2.6.
- macOS VPN proxy access and tunnel probe fixed; SOCKS accessor kept working for mixed inbound.
- Large backup import fixed, including backup file import return types.

Contributors: ZeroOrbitLabs (owner/maintainer), Muse (implementation), Claude (independent review).
