#!/usr/bin/env bash
# Verifies the built APK requests only the allowed permissions and never INTERNET.
set -euo pipefail
APK="$1"
AAPT2=$(ls -d "$ANDROID_HOME"/build-tools/*/ | sort -V | tail -1)aapt2
perms=$("$AAPT2" dump permissions "$APK" | sed -n "s/^uses-permission: name='\([^']*\)'.*/\1/p")
echo "Permissions in $APK:"; echo "$perms"
allowed='^(android\.permission\.QUERY_ALL_PACKAGES|android\.permission\.REQUEST_INSTALL_PACKAGES|com\.lam\.sscanner\.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION)$'
status=0
if echo "$perms" | grep -qx 'android.permission.INTERNET'; then
  echo "ERROR: INTERNET permission present — offline core violated" >&2; status=1
fi
while read -r p; do
  [ -z "$p" ] && continue
  if ! [[ "$p" =~ $allowed ]]; then echo "ERROR: unexpected permission $p" >&2; status=1; fi
done <<< "$perms"
[ $status -eq 0 ] && echo "permission guard: OK"
exit $status
