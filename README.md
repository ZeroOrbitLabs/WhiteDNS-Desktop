# WhiteDNS Desktop

WhiteDNS Desktop is a desktop application for running a local DNS tunneling client, with a proxy mode and a managed system proxy, for macOS, Windows, and Linux.

> **NOTICE:** WhiteDNS is source-available proprietary software. The code is published for transparency, review, and contribution to this official project only. You may not copy the app into a separate product, publish modified builds, repackage installers, redistribute binaries, clone the branding, or reuse the WhiteDNS name, logo, icon, design, or visual identity. See [LICENSE.MD](./LICENSE.MD).

> **DOWNLOAD WARNING:** Releases are published only from this repository. A WhiteDNS Desktop installer found on any other site, mirror, or marketplace is not an official build and may be modified, outdated, or unsafe.

Official channel: [https://t.me/whitedns](https://t.me/whitedns)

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
- **Scan limits aligned at 15,000,000**: UI range cap and CIDR prefix expansion now match the backend budget.

## What's new in desktop-v1.4.13

- **Fixed the resolver scanner hanging above ~40,000 IPs**: resolver lists now scan smoothly up to **15,000,000 IPs** with bounded memory (external on-disk deduplication, chunked execution, throttled progress), even if a scan takes hours.
- **Fixed Soar hanging above 3,000 resolvers, returning empty scans, and failing to connect**: Soar scanning is chunked with up to 64 workers, a two-stage probe, streaming incremental results, and diagnostic reasons instead of a silent empty result.
- **Fixed connected scans building every connection in RAM**: MasterDNS and StormDNS connected scans are chunked (8,192 at a time) with cumulative progress.
- **Fixed the universal macOS CI verify step** failing on a missing `cottendns-client-darwin-amd64` helper: amd64 helpers are preserved across the arm64 build and both architectures are verified.
- **Single universal macOS build**: one unsigned universal DMG (Apple Silicon + Intel) instead of separate per-architecture builds, published with `SHA256SUMS.txt` so downloads can be verified.

See [CHANGELOG.md](CHANGELOG.md) for the full list of changes and bug fixes.

## Download and subscriptions

Download the official [latest desktop release](https://github.com/WhiteDNS/WhiteDNS-Desktop/releases/latest).
Use the Windows x64 ZIP on ordinary Intel/AMD PCs; Windows ARM64 is for Windows on ARM.
macOS ships as a single universal DMG for Apple Silicon and Intel; Linux packages are available for Intel/AMD and ARM64.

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
uses [Xray-core](https://github.com/XTLS/Xray-core). The MasterDNS and StormDNS
engines are vendored in-tree under their own terms. Soar v0.2.6 is Apache-2.0 licensed and includes WhiteDNS transport changes; see [third-party notices](THIRD_PARTY_NOTICES.md).

## Features

- DNS tunneling client for macOS, Windows, and Linux.
- Selectable engine: CottenDNS, MasterDNS, StormDNS, or Soar.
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
