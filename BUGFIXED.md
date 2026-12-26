# Bug fixes in this fork

All bugs fixed in the ZeroOrbitLabs WhiteDNS Desktop fork, newest first.

## Unreleased (2026-12-26 audit)
- 54 confirmed audit findings fixed (1 critical, 9 high, 33 medium, 11 low) plus 6 suspected items investigated; see CHANGELOG Unreleased entry. Residuals: session cookie stays 8-bit (authenticity no longer depends on it under AEAD), Soar handshake transcript lacks zone (upstream protocol change), CottenMax label session binding enforced via 5-minute expiry and replay cap.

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
