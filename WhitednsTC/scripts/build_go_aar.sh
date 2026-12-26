#!/bin/sh
# Build app/libs/tunnelengine.aar from the in-tree Go engine sources.
# Requires: ANDROID_HOME (or ANDROID_SDK_ROOT) pointing at an Android SDK
# with an NDK installed, Go 1.25+, and gomobile/gobind on PATH.
set -eu

ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$ANDROID_HOME" ]; then
    echo "ANDROID_HOME (or ANDROID_SDK_ROOT) must point to the Android SDK." >&2
    exit 1
fi
# Resolve to an absolute path before cd, so a relative ANDROID_HOME works.
case "$ANDROID_HOME" in
    /*) ;;
    *) ANDROID_HOME="$PWD/$ANDROID_HOME" ;;
esac
export ANDROID_HOME ANDROID_SDK_ROOT="$ANDROID_HOME"

cd "$(dirname "$0")/../engine"
mkdir -p ../app/libs
gomobile bind -target=android -androidapi 26 \
    -o ../app/libs/tunnelengine.aar ./tunnelengine
echo "Wrote app/libs/tunnelengine.aar"
