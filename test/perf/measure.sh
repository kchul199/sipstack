#!/usr/bin/env bash
# Per-call cost of the VBGW chain (PRF-001): botengine (echo) <- vbgw-media
# <- vbgw <- sipsim with RTP. For each N it keeps N calls up, waits for them
# to settle, samples both processes for -for, and prints one JSON line per
# process. Run from the repository root after building the binaries:
#   go build -o bin/ ./cmd/vbgw ./cmd/vbgw-media ./test/botengine/cmd/botengine ./tools/sipsim ./tools/soak
#   test/perf/measure.sh 50 100 200 > perf.jsonl
# SRTP adds the per-packet cost of srtp's benchmark (sizing.md 3-2); the load
# tool speaks plain RTP only.
set -euo pipefail
B=${BIN:-bin}
SAMPLE=${SAMPLE:-30s}
SIG=127.0.0.1:5390 MEDIA=127.0.0.1:5391 WS=127.0.0.1:5392 ADM=127.0.0.1:5393 MADM=127.0.0.1:5394
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT
$B/botengine -ws $WS -grpc "" -token t >/dev/null 2>&1 & pids+=($!)
sleep 0.3
$B/vbgw-media -listen $MEDIA -media-ip 127.0.0.1 -rtp-min 30000 -rtp-max 39999 -max-calls 5000 -bot ws://$WS/v0/session -bot-token t -admin $MADM -drain 0 >"${LOGDIR:-/tmp}/perf-media.log" 2>&1 & pids+=($!); MPID=$!
sleep 0.3
$B/vbgw -listen $SIG -media $MEDIA -bot -log off -from-caller -admin $ADM -max-calls 5000 -drain 0 >"${LOGDIR:-/tmp}/perf-vbgw.log" 2>&1 & pids+=($!); GPID=$!
sleep 0.5
idle_g=$(awk '/VmRSS/{print $2}' /proc/$GPID/status); idle_m=$(awk '/VmRSS/{print $2}' /proc/$MPID/status)
for n in "$@"; do
  hold=$(( ${SAMPLE%s} + 40 ))
  $B/sipsim -target $SIG -scenario call -calls "$n" -cps 50 -hold "${hold}s" -duration "$(( n / 50 + 2 ))s" -rtp -socks 4 >/dev/null 2>&1 & LP=$!
  sleep $(( n / 50 + 8 ))
  $B/soak sample -pid "$GPID" -metrics "http://$ADM/metrics" -calls "$n" -idle-rss-kb "$idle_g" -for "$SAMPLE" -label "vbgw plain" &
  $B/soak sample -pid "$MPID" -metrics "http://$MADM/metrics" -calls "$n" -idle-rss-kb "$idle_m" -for "$SAMPLE" -label "vbgw-media plain"
  wait $! 2>/dev/null || true
  wait "$LP" || true
done
