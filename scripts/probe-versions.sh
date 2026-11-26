#!/usr/bin/env bash
# Prints the latest stable version of each pinned dependency (informational; never fails the build).
set -u
g='https://dl.google.com/dl/android/maven2'
m='https://repo1.maven.org/maven2'
probe() { # repo path pinned
  v=$(curl -fsSL "$1/$2/maven-metadata.xml" 2>/dev/null | grep -o '<version>[^<]*' | sed 's/<version>//' \
      | grep -viE 'alpha|beta|rc|dev|-M[0-9]|snapshot' | sort -V | tail -1)
  echo "| ${2//\//:} | $3 | ${v:-?} |"
}
{
echo "### Dependency version probe"
echo "| Coordinate | Pinned | Latest stable |"
echo "|---|---|---|"
probe $g com/android/tools/build/gradle 8.7.3
probe $g com/android/tools/build/apksig 8.7.3
probe $g com/android/tools/smali/smali-dexlib2 3.0.3
probe $g androidx/compose/compose-bom 2024.12.01
probe $g androidx/activity/activity-compose 1.9.3
probe $g androidx/lifecycle/lifecycle-runtime-compose 2.8.7
probe $g androidx/navigation/navigation-compose 2.8.5
probe $g androidx/room/room-runtime 2.6.1
probe $g androidx/core/core-ktx 1.15.0
probe $m org/jetbrains/kotlin/kotlin-gradle-plugin 2.1.0
probe $m com/google/devtools/ksp/symbol-processing-api 2.1.0-1.0.29
probe $m org/jetbrains/kotlinx/kotlinx-coroutines-core 1.9.0
probe $m org/jetbrains/kotlinx/kotlinx-serialization-json 1.7.3
} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
exit 0
