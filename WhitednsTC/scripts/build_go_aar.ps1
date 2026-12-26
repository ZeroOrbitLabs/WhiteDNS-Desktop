param(
    [string]$AndroidHome = $env:ANDROID_HOME,
    # Relative to engine/ (the script Push-Location's there before use),
    # i.e. WhitednsTC/app/libs/tunnelengine.aar, same as build_go_aar.sh.
    [string]$Output = "..\app\libs\tunnelengine.aar"
)

$ErrorActionPreference = "Stop"
if (-not $AndroidHome) {
    throw "ANDROID_HOME must point to the Android SDK."
}
# Resolve to an absolute path before Push-Location, so a relative
# ANDROID_HOME works (parity with build_go_aar.sh).
if (-not [System.IO.Path]::IsPathRooted($AndroidHome)) {
    $AndroidHome = Join-Path (Get-Location) $AndroidHome
}
$env:ANDROID_HOME = $AndroidHome
$env:ANDROID_SDK_ROOT = $AndroidHome

Push-Location "$PSScriptRoot\..\engine"
try {
    # No `go mod tidy` / `gomobile init` here: building must not mutate
    # go.mod/go.sum or download tools. Install gomobile/gobind beforehand.
    $outDir = Split-Path $Output
    if ($outDir) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
    gomobile bind -target=android -androidapi 26 -o $Output .\tunnelengine
}
finally {
    Pop-Location
}
