# WhiteDns TC

WhiteDns TC is an Android 8+ endpoint testing and tunnel-readiness verifier for endpoints explicitly supplied or approved by the user. It is not a mass scanner and contains no discovery logic, telemetry, analytics, or hidden upload path.

## Release status

WhiteDns TC is **not part of the WhiteDNS Desktop release**. Desktop
releases (`desktop-v*`) ship macOS, Windows, and Linux builds only; they
contain no Android artifact, and this repository publishes no signed
or release APK of WhiteDns TC. It is also not the WhiteDNS Android client. The Android
code in this directory is source-only: anyone building it produces a
local debug APK themselves (below). Changes to this code therefore do
not reach desktop users, and a desktop release says nothing about the
state of this app.

Last verification, 2026-12-26 (Linux x86_64, JetBrains Runtime 21,
Android SDK platform 36 / build-tools 36.0.0, NDK r27d, Go 1.25.5):

- Go engine: `go test ./...` in `engine/` passes.
- `scripts/build_go_aar.sh` builds `app/libs/tunnelengine.aar`
  (armeabi-v7a, arm64-v8a, x86, x86_64) from `engine/` sources.
- All 27 Kotlin app sources compile against platform 36 and that AAR
  (Kotlin 1.9.22, Compose compiler 1.5.10), and the JVM unit test
  (`EndpointParserTest`) passes. Only pre-existing deprecation warnings
  for `Icons.Filled.List` remain.
- The Gradle wrapper build (`assembleDebug` / `testDebugUnitTest`) was
  **not** run in that verification environment, because its sandbox
  blocks the loopback TCP the Gradle daemon needs. Treat the Gradle
  path below as the intended build, verified by compilation and unit
  test of the same sources, not as a completed Gradle run. There is no
  instrumented/on-device test coverage.

## Build

Prerequisites:

- Android SDK with platform 36, build-tools 36.0.0, and an NDK installed;
  `ANDROID_HOME` pointing at it (absolute path)
- JDK 17+ to run Gradle; the Gradle daemon JVM criteria in
  `gradle/gradle-daemon-jvm.properties` request JetBrains Runtime 21,
  and `settings.gradle.kts` applies the foojay-resolver-convention
  plugin, which provisions that daemon JVM if it is not installed.
  Android Studio's bundled JBR also works.
- Go 1.25+ and `gomobile`/`gobind` on `PATH`, at the
  `golang.org/x/mobile` version pinned in `engine/go.mod` -- install
  them from inside `engine/` so the pin applies, not `@latest`:
  `cd engine && go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind`

First build the Go engine AAR from `engine/` sources. The app does not
compile without it (`GoEngineBridge` imports `tunnelengine.Tunnelengine`
from it); a `verifyTunnelEngineAar` Gradle task is intended to fail
fast with this instruction if it is missing (part of the unexecuted
Gradle path disclosed above). The AAR is a local build output: it is
git-ignored and must not be committed or downloaded.

Linux/macOS:

```sh
export ANDROID_HOME=/path/to/android-sdk
./scripts/build_go_aar.sh
./gradlew testDebugUnitTest assembleDebug
```

Windows (PowerShell; this path was not executed in the 2026-12-26
verification, which had no Windows machine):

```powershell
$env:ANDROID_HOME='C:\path\to\android-sdk'
powershell -ExecutionPolicy Bypass -File .\scripts\build_go_aar.ps1
.\gradlew.bat testDebugUnitTest assembleDebug
```

APK output:

```text
app/build/outputs/apk/debug/app-debug.apk
```

## Project Structure

- `engine/tunnelengine`: Go protocol engine exposed through gomobile JSON functions.
- `app/src/main/java/com/tunnelcheck/app/engine`: Kotlin bridge into the Go AAR.
- `data/local`: Room database and DAO.
- `data/repo`: repository, adaptive concurrency, foreground-service orchestration.
- `data/export`: endpoint import parsing and JSON/CSV/TXT export.
- `ui`: Jetpack Compose Material 3 screens.
- `service`: foreground scan service.
- `worker`: WorkManager entry point for explicit scheduled retest work.

## Current Features

- Quick test for one host and multiple ports.
- Bulk import from TXT, CSV, and JSON-like endpoint lists.
- Real Go protocol probes for TCP, TLS, HTTP/HTTPS, WebSocket upgrade, UDP response, QUIC/H3 handshake, and DNS over UDP/TCP.
- Conservative weighted scoring with false-positive reduction.
- Room-backed history with filters for Tunnel Ready, TLS, WebSocket, low latency, and high stability.
- JSON, CSV, and TXT export.
- Foreground service during active scans and coroutine cancellation from UI.

## Safety Boundary

WhiteDns TC only tests endpoints the user enters, imports, or explicitly approves through feeds. There is no IP range expansion, no background discovery, and no telemetry. Community feed support should remain opt-in and should treat every imported URL as user-approved input.
