# WhiteDNS Desktop

WhiteDNS Desktop is a desktop application for running a local DNS tunneling client, with a proxy mode and a managed system proxy, for macOS, Windows, and Linux.

> **NOTICE:** WhiteDNS is source-available proprietary software. The code is published for transparency, review, and contribution to this official project only. You may not copy the app into a separate product, publish modified builds, repackage installers, redistribute binaries, clone the branding, or reuse the WhiteDNS name, logo, icon, design, or visual identity. See [LICENSE.MD](./LICENSE.MD).

> **DOWNLOAD WARNING:** Releases are published only from this repository. A WhiteDNS Desktop installer found on any other site, mirror, or marketplace is not an official build and may be modified, outdated, or unsafe.

Official channel: [https://t.me/whitedns](https://t.me/whitedns)

## What's new in desktop-v1.4.29

- **CottenMax verifying reset fixed.** The client sends stream-admission descriptor v2; a Cotten server on the older ac8e86e build only verifies v1 and reset the probe stream before it opened. The production server now runs a build from this fork's engine source. If you run your own CottenMax server, update it to a matching build — the client will not silently downgrade admission or FEC.

## What's new in desktop-v1.4.28

- **StormDNS engine removed.** In this fork StormDNS was never a separate engine: it shared the MasterDNS client and protocol, and the official StormDNS server binary is an old plaintext build that does not work with the current client without the Legacy compatibility toggle. Keeping it only added maintenance surface and confusion, and MasterDNS covers the same path, so the engine, its vendored source, and its settings are gone. Saved StormDNS connection/settings profiles and old `stormdns://` links migrate to MasterDNS automatically; nothing else changes.
- CottenMax startup retry pacing is back to the 1.4.23 behaviour that recovered on lossy paths (backoff 1,2,4,8,8s; FEC confirmation and probe resets get several attempts before a clear terminal failure) — still no endless verifying and no silent FEC downgrade.
- macOS VPN mode no longer asks for the administrator password on every reopen: the installed proxy helper is tried via sudo first, and install/repair with a password happens only if that fails.
- Master: the production servers now run the encrypted-downstream protocol, so default settings connect; the Legacy server compatibility toggle stays off.

## What's new in desktop-v1.4.26

- CottenMax startup failures that cannot heal by retrying (server never confirms download FEC, or the probe stream is reset repeatedly) now stop with a clear, actionable error instead of an endless connecting retry; a plain stream reset is no longer mislabeled as FEC incompatibility.
- macOS VPN mode asks for the administrator password only when the proxy helper is first installed or needs repair — not on every reopen.
- Master/Storm gained an explicit "Legacy server compatibility" toggle (default off) for servers not yet updated to the encrypted-downstream protocol (previously every resolver failed with UPLOAD_MTU 0); MTU probe logs now state the specific failure reason.

## What's new in desktop-v1.4.24

- **Release provenance attestation**: release assets carry GitHub artifact attestation; verify a download with `gh attestation verify` (see "Verifying a download" below).
- **ACK/RTO residual fixed** in all three engines: forged ACKs can no longer drop unsent data after a failed enqueue/requeue. No protocol change.
- **Honest audit counts** in BUGFIXED/CHANGELOG (49 of 54 fully fixed in 1.4.23, 5 partial) and **WhitednsTC Android** compile regression fixed and toolchain-tested (not part of the desktop release).

## What's new in desktop-v1.4.19

- **Soar startup no longer freezes at "Starting Soar"**: Soar v0.2.6 verification races three parallel HTTPS streams and retries once within the dial budget, with live session progress. No other engine changed; sidebar commits unchanged (CottenDNS `ac8e86ed83a5`, StormDNS `a9a8e92a51f0`, MasterDnsVPN `7198b45b86c7`, Soar `v0.2.6`).

## What's new in desktop-v1.4.18

- **StormDNS updated to latest upstream** (commit `a9a8e92a51f0`, 2026-10-23) in both the app and the production server, with local WhiteDNS patches preserved. Adds NS/CNAME/SRV/RANDOM/AUTO tunnel query types. Sidebar engine commits: CottenDNS `ac8e86ed83a5`, StormDNS `a9a8e92a51f0`, MasterDnsVPN `7198b45b86c7`, Soar `v0.2.6`.

## What's new in desktop-v1.4.17

- **MasterDnsVPN aligned with the production server** (commit `7198b45b86c7`); local WhiteDNS logic extracted to `whitedns_*.go`, upstream FastStart off by default (`WHITEDNS_MASTER_FAST_START`) preserving prior fix logic.
- **Engine commits shown in the sidebar**, matching the server: CottenDNS `ac8e86ed83a5`, StormDNS `87348df5b11f`, MasterDnsVPN `7198b45b86c7`, Soar `v0.2.6`.

## What's new in desktop-v1.4.16

- **Round-trip display fixed**: the tunnel latency probe now reads the effective CottenDNS auth settings (StormDNS/MasterDnsVPN display was already correct and is unchanged), instead of failing SOCKS auth negotiation and showing 100% loss while the tunnel worked. Display-only fix; connection and engine logic untouched.

## What's new in desktop-v1.4.15

- **Embedded CottenDNS core aligned with the production server** (`v2026.11.04.181141-ac8e86e`, commit `ac8e86ed83a5`). The app previously embedded the app-engine line (`750670318c21`) carrying newer CottenMax traffic-profile/FEC changes the server does not run; client and server now run the same core revision. StormDNS source is likewise aligned with the production server commit `87348df5b11f` (local patches rebased cleanly). MasterDnsVPN alignment is pending a dedicated reviewed merge (see `vendor/masterdns.json`).

## What's new in desktop-v1.4.14

- **Main page no longer shows 0 valid resolvers** while CottenDNS MTU testing is finding them; live progress counts, real standby list, and empty heartbeats cannot erase a known pool.
- **Soar log spam fixed**: deduplicated telemetry with true counts; machine lines stay out of the user log.
- **No more infinite session 90% hang**: progress-aware startup deadline with a clear failure message.

## What's new in desktop-v1.4.13

- **Fixed connected scans building every connection in RAM**: MasterDNS and StormDNS connected scans are chunked (8,192 at a time) with cumulative progress.
- **Fixed the universal macOS CI verify step** failing on a missing `cottendns-client-darwin-amd64` helper: amd64 helpers are preserved across the arm64 build and both architectures are verified.
- **Single universal macOS build**: one unsigned universal DMG (Apple Silicon + Intel) instead of separate per-architecture builds, published with `SHA256SUMS.txt` so downloads can be verified.

See [CHANGELOG.md](CHANGELOG.md) for the full list of changes and bug fixes.

## Download and subscriptions

Download the official [latest desktop release](https://github.com/ZeroOrbitLabs/WhiteDNS-Desktop/releases/latest).
Use the Windows x64 ZIP on ordinary Intel/AMD PCs; Windows ARM64 is for Windows on ARM.
macOS ships as a single universal DMG for Apple Silicon and Intel; Linux packages are available for Intel/AMD and ARM64.

### Verifying a download

Release assets are built by the `Desktop Release Builds` GitHub Actions
workflow, which publishes a Sigstore build-provenance attestation for every
release file (including `SHA256SUMS.txt`). Attestations exist only for
assets published under
[`ZeroOrbitLabs/WhiteDNS-Desktop`](https://github.com/ZeroOrbitLabs/WhiteDNS-Desktop/releases);
assets from the older `WhiteDNS/WhiteDNS-Desktop` releases predate
attestations and will not pass verification; avoid other mirrors. With the
[GitHub CLI](https://cli.github.com/) installed and signed in
(`gh auth login`; online verification needs it even for public
repositories), verify a downloaded file before running it — replace the
file name with the one you downloaded:

```sh
gh attestation verify WhiteDNS-Desktop-<version>-macos-universal.dmg \
  --repo ZeroOrbitLabs/WhiteDNS-Desktop \
  --signer-workflow ZeroOrbitLabs/WhiteDNS-Desktop/.github/workflows/desktop-release.yml
```

A successful verification proves the file's digest was attested by that
workflow in that repository; a failure means the file was not produced by
the official release workflow — do not run it. You can also check integrity
against the checksum file (`sha256sum -c --ignore-missing SHA256SUMS.txt`,
or `shasum -a 256 -c --ignore-missing SHA256SUMS.txt` on macOS), but checksums alone do not
prove who published a file. Attestation is not Apple notarization or
Windows code signing, so operating-system unsigned-app warnings can still
appear. Releases published before attestations were added have only
`SHA256SUMS.txt` and will not pass attestation verification.

To use a WhiteDNS Soar panel account:

1. Copy its **subscription URL** from the panel.
2. Open **Connections → Import**, paste the HTTPS URL, then choose **Import**.
3. Select the imported connection and connect. The account's DNS resolvers and Soar settings are imported together.
4. Use **Refresh subscriptions** while disconnected to receive account changes. Due subscriptions also refresh when the app opens while disconnected.

A `soar://` profile link can also be imported, but does not receive subscription updates.
HTTP subscriptions need explicit consent because they are unencrypted. Keep subscription URLs and full backups private.
Saved profiles remain available when a subscription download fails; the server still enforces expiry and quotas.
See [the Soar and subscription guide](docs/SOAR-SUBSCRIPTIONS.md).

## Credits

WhiteDNS is backed by the [MasterDNS Client](https://github.com/masterking32/MasterDnsVPN)
project, integrates [Lantern Soar](https://github.com/getlantern/soar), and vendors the CottenDNS engine from
[TaJirax/cottenDNS](https://github.com/TaJirax/cottenDNS) at the commit pinned
in [`vendor/cottendns.json`](./vendor/cottendns.json).

The desktop shell is built with [Wails](https://wails.io), and the proxy hop
uses [Xray-core](https://github.com/XTLS/Xray-core). The MasterDNS
engine is vendored in-tree under its own terms. Soar v0.2.6 is Apache-2.0 licensed and includes WhiteDNS transport changes; see [third-party notices](THIRD_PARTY_NOTICES.md).

## Features

- DNS tunneling client for macOS, Windows, and Linux.
- Selectable engine: CottenDNS, MasterDNS, or Soar.
- Local SOCKS5 and HTTP proxy, with an optional managed system proxy that is
  restored on disconnect and after an unclean exit.
- Multi-domain connection profiles, with import, export, and bulk management.
- Resolver profile management with validation, plus a DNS resolver scanner.
- IPv4 and IPv6 resolver endpoints, including bracketed ports and bounded CIDR
  imports, with automatic IPv4-to-IPv6 failover or selectable dual-stack modes.
- Full CottenDNS option editor covering the complete engine schema, grouped by
  category, showing the value each profile will actually run with.
- Engine presets, including speed, survival, and TCP-survival.
- Live connection progress, resolver state, traffic statistics, and logs.
- HTTPS subscriptions with refresh, account traffic/quota/expiry metadata, and cached profiles.
- Soar advanced transport, discovery, DNS packet and stream settings with help on each question mark.
- Full backup and restore of every saved profile through native file dialogs.

## Building

Requires Go 1.26.9+, Node 24+, and the Wails CLI.

```sh
make -C desktop deps     # install frontend and Go dependencies
make -C desktop build    # build the frontend and desktop binary
make -C desktop test     # Go tests and the frontend production build
```

Release packages for the full platform matrix are produced by the
`Desktop Release Builds` workflow from a `desktop-v*` tag.

## Android code in this repository (WhitednsTC)

`WhitednsTC/` contains WhiteDns TC, an Android endpoint-testing app. It
is **not** part of the desktop release: `desktop-v*` releases ship
macOS, Windows, and Linux only, contain no Android artifact, and this
repository publishes no signed or release APK for it. It is also not the WhiteDNS Android
client. The Android code is source-only and builds locally into a debug
APK; see [WhitednsTC/README.md](WhitednsTC/README.md) for its build
steps and last verification status (2026-12-26: Go engine tests pass,
all Kotlin sources compile against SDK platform 36, unit test passes;
the Gradle wrapper build itself was not run in that sandbox).

## Reporting problems

Open an issue with the app version, your operating system, and the relevant
runtime log. Encryption keys and credentials are redacted from exported
diagnostics; please check any log you attach before posting it.

## Security

Report vulnerabilities privately to the official WhiteDNS team via the channel
above rather than opening a public issue. Section 6 of the license covers
security research and responsible disclosure.

## CottenMax beta on the current Desktop client

The `beta/cottenmax-20261021` branch combines the latest main interface with the reviewed CottenDNS core [`e50a43ef`](https://github.com/WhiteDNS/CottenDNS/commit/e50a43ef75ad10ae2ffbfa106d13c50de3e77624), including [PR #15](https://github.com/WhiteDNS/CottenDNS/pull/15). [Debug builds and test results](https://github.com/WhiteDNS/WhiteDNS-Desktop/actions?query=branch%3Abeta%2Fcottenmax-20261021) are available as workflow artifacts; these are beta builds, with no stable app release published by this update.

Select a CottenDNS connection and a CottenDNS settings profile. Open **Settings → CottenDNS → CottenDNS mode**, select **CottenMax (beta)**, save and reconnect. The existing domain, key and resolver profile are reused.

- Normal and Max coexist on an updated Max-enabled CottenDNS server. If Max cannot connect, switch back to Normal using the same profile.
- UDP, TCP and automatic UDP/TCP selection apply to actual tunnel connections and Max resolver scanning. Encrypted DNS, padding, standby domains, discovery and query shaping remain optional.
- Scans show testing and verified DNS paths. Max connection readiness waits for the core's authenticated tunnel-transfer marker.
- Max options stay inside CottenDNS. The current main Soar engine, subscriptions and other engine controls remain available.

## Contributors

- **Muse** — implementation, debugging, tests, and release engineering for this fork.
- **Claude** — independent code review and correctness confirmation (final verdict: GO for desktop-v1.4.13).
