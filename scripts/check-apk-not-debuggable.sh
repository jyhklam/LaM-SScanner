#!/usr/bin/env bash
# Fails if the APK is a debuggable (test) build. A debuggable app's data can be read over USB, so it is never published.
set -euo pipefail
APK="$1"
AAPT2=$(ls -d "$ANDROID_HOME"/build-tools/*/ | sort -V | tail -1)aapt2
if "$AAPT2" dump badging "$APK" | grep -q "^application-debuggable"; then
  echo "ERROR: $APK is debuggable (a test build)" >&2
  exit 1
fi
echo "release guard: OK (not debuggable)"
