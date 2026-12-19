#!/bin/bash
# Records Chromium on an Android emulator or a phone with `adb root` into twinr-capture's golden
# format: the navigation a user types into the address bar, over HTTP/2 with client hints, then
# over HTTP/1.1 by TLS and by plain `http`.
#
# usage: xtask/android_capture.sh <out-dir> <--client-hints|--http1> <label>
#
# It needs a device whose Chromium runs at full speed: an x86_64 build on an x86_64 emulator, an
# arm64 build on an arm64 host's emulator, or a phone. Chromium for arm64 under the x86_64
# emulator's ARM translation, on two cores, stops responding before its address bar takes input.
# ADB and TWINR_CAPTURE name the adb and twinr-capture binaries.
set -u
OUT=$1; MODE=$2; LABEL=$3
ADB=${ADB:-adb}
CAPTURE=${TWINR_CAPTURE:-target/debug/twinr-capture}
PKG=org.chromium.chrome
FLAGS="--ignore-certificate-errors --disable-fre --no-default-browser-check --no-first-run --disable-field-trial-config --lang=en-US --host-resolver-rules=\"MAP h1.test 127.0.0.1\""

device() { "$ADB" "$@" </dev/null; }

center() {
  device shell uiautomator dump /sdcard/ui.xml >/dev/null 2>&1
  device shell cat /sdcard/ui.xml | grep -o "resource-id=\"$PKG:id/$1\"[^>]*bounds=\"[^\"]*\"" | head -1 \
    | sed -E 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]"/\1 \2 \3 \4/' \
    | awk '{print int(($1+$3)/2), int(($2+$4)/2)}'
}

type_url() {
  device shell am force-stop $PKG
  device shell pm clear $PKG >/dev/null
  device shell pm grant $PKG android.permission.POST_NOTIFICATIONS
  device shell am start -n $PKG/com.google.android.apps.chrome.Main -a android.intent.action.VIEW -d about:blank >/dev/null
  for _ in $(seq 1 12); do
    sleep 5
    local bar; bar=$(center url_bar)
    if [ -n "$bar" ]; then
      device shell input tap $bar; sleep 2
      device shell input text "$1"; sleep 1
      device shell input keyevent 66
      return 0
    fi
  done
  echo "no address bar for $1" >&2
  return 1
}

mkdir -p "$OUT"
coproc SERVER { exec "$CAPTURE" --listen 127.0.0.1:0 "$MODE" --browser "$LABEL" --out "$OUT"; }
read -r -t 10 BANNER <&"${SERVER[0]}"
URL=$(echo "$BANNER" | grep -o 'https://[^ ]*')
PORT=$(echo "$URL" | sed -E 's#.*:([0-9]+)/.*#\1#')
device reverse tcp:"$PORT" tcp:"$PORT" >/dev/null
device shell "echo 'chrome $FLAGS' > /data/local/tmp/chrome-command-line"
URLS=("$URL")
[ "$MODE" = "--http1" ] && URLS+=("http://h1.test:$PORT/")
for target in "${URLS[@]}"; do
  type_url "$target" || continue
  end=$((SECONDS + 40))
  while [ $SECONDS -lt $end ]; do
    if read -r -t 5 LINE <&"${SERVER[0]}"; then echo "$LINE"; fi
  done
done
device shell am force-stop $PKG
kill "$SERVER_PID" 2>/dev/null
device reverse --remove tcp:"$PORT" >/dev/null
