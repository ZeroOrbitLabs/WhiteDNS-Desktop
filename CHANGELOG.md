# Changelog

All notable changes to WhiteDNS Desktop (this fork) are documented here.

## desktop-v1.4.13 — 2026-12-18

- Fixed the resolver scanner hanging above ~40,000 IPs: resolver lists now scan smoothly up to 15,000,000 IPs with bounded memory. Progress events no longer serialize the full state, deduplication is external/on-disk, execution is chunked (8,192 at a time), and the UI receives a bounded sample.
- Fixed Soar hanging above 3,000 resolvers, returning empty scans, and failing to connect: up to 64 workers, two-stage probing, streaming incremental results, light progress events, and diagnostic reasons for empty scans. The embedded Soar version is v0.2.6.
- Fixed MasterDNS and StormDNS connected scans building every domain x resolver connection in RAM: both are now chunked with cumulative progress.
- Fixed the universal macOS CI verify step failing with a missing `cottendns-client-darwin-amd64` helper, and hardened the helper backup/restore so stale files cannot leak into verification.
- Single universal macOS build: one unsigned universal DMG (Apple Silicon + Intel) instead of separate per-architecture builds, with `SHA256SUMS.txt` published alongside for download verification.
- Added Linux and Windows builds to the same release: Windows x64 and ARM64 ZIPs; Linux amd64/arm64 tar.gz, .deb and .rpm, amd64 AppImage and Arch package. Windows now cross-builds on Linux CI runners (it previously queued behind macOS runners and was cancelled before starting), and `SHA256SUMS.txt` covers every asset.

Contributors: @ZeroOrbitLabs (project owner/maintainer), Muse (implementation) and Claude (independent review, GO verdict).
