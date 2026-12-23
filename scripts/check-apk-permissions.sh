#!/usr/bin/env bash
# Verifies the built APK requests only the allowed permissions.
# INTERNET is allowed only for Settings > App updates; the scanning engine stays offline (check-engine-imports.sh).
set -euo pipefail
APK="$1"
AAPT2=$(ls -d "$ANDROID_HOME"/build-tools/*/ | sort -V | tail -1)aapt2
perms=$("$AAPT2" dump permissions "$APK" | sed -n "s/^uses-permission: name='\([^']*\)'.*/\1/p")
echo "Permissions in $APK:"; echo "$perms"
allowed='^(android\.permission\.INTERNET|android\.permission\.QUERY_ALL_PACKAGES|android\.permission\.REQUEST_INSTALL_PACKAGES|com\.lam\.sscanner\.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION)$'
status=0
while read -r p; do
  [ -z "$p" ] && continue
  if ! [[ "$p" =~ $allowed ]]; then echo "ERROR: unexpected permission $p" >&2; status=1; fi
done <<< "$perms"
[ $status -eq 0 ] && echo "permission guard: OK"
exit $status
