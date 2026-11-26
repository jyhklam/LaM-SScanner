#!/usr/bin/env bash
# Fails if the engine (pure JVM, offline) imports Android or any networking API.
set -euo pipefail
cd "$(dirname "$0")/.."
pattern='^import (android\.|java\.net\.(Socket|URLConnection|HttpURLConnection|InetAddress|URL)\b|okhttp3\.|javax\.net\.)'
if grep -rnE "$pattern" engine/src/main/kotlin; then
  echo "ERROR: forbidden import in engine/ (offline guard)" >&2
  exit 1
fi
if grep -rnE '\b(java\.net\.URL\(|openConnection\(|InetAddress\.)' engine/src/main/kotlin; then
  echo "ERROR: network call in engine/ (offline guard)" >&2
  exit 1
fi
echo "engine import guard: OK"
