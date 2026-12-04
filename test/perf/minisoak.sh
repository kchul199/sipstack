#!/usr/bin/env bash
# A short soak to try the tools end to end (minutes, not hours): the same
# chain as measure.sh, N calls for LOAD, then idle for IDLE, scraped every
# EVERY. The real 24-hour run is docs/soak.md.
set -euo pipefail
B=${BIN:-bin}; N=${N:-100}; LOAD=${LOAD:-240}; IDLE=${IDLE:-360}; EVERY=${EVERY:-15s}; OUT=${OUT:-/tmp/minisoak}
SIG=127.0.0.1:5390 MEDIA=127.0.0.1:5391 WS=127.0.0.1:5392 ADM=127.0.0.1:5393 MADM=127.0.0.1:5394
mkdir -p "$OUT"; rm -f "$OUT/soak.csv"
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT
$B/botengine -ws $WS -grpc "" -token t >/dev/null 2>&1 & pids+=($!)
sleep 0.3
$B/vbgw-media -listen $MEDIA -media-ip 127.0.0.1 -rtp-min 30000 -rtp-max 39999 -bot ws://$WS/v0/session -bot-token t -admin $MADM -drain 0 >"$OUT/media.log" 2>&1 & pids+=($!)
sleep 0.3
$B/vbgw -listen $SIG -media $MEDIA -bot -log off -from-caller -admin $ADM -drain 0 >"$OUT/vbgw.log" 2>&1 & pids+=($!)
sleep 0.5
$B/soak scrape -url "http://$ADM/metrics" -url "http://$MADM/metrics" -every "$EVERY" -for "$(( LOAD + IDLE ))s" -out "$OUT/soak.csv" & SP=$!
# calls of 20 s each, N up at a time, for LOAD seconds
$B/sipsim -target $SIG -scenario call -calls "$N" -cps 20 -hold 20s -duration "${LOAD}s" -rtp -socks 4 -every 60s > "$OUT/load.jsonl" || true
wait $SP || true
$B/soak analyze -in "$OUT/soak.csv" -warmup 60s -idle-from "$(( LOAD + 25 ))s" -svg "$OUT/svg" > "$OUT/verdict.json" || true
cat "$OUT/verdict.json"
tail -1 "$OUT/load.jsonl"
