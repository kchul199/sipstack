#!/bin/bash
# Runs the echo UAS and the load generator inside a private network
# namespace with netem on the loopback interface. No root needed: the
# namespace comes from "unshare -rn" (user + network namespace).
#
# usage: netem.sh "<netem args>" "<sipsim args>"
#   netem.sh "loss 5% delay 20ms 10ms" "-scenario call -cps 100 -duration 20s -hold 1s"
# Needs bin/echouas and bin/sipsim next to this script's parent (see test/env/README.md).
set -u
NETEM="$1"; SIM="$2"
BIN="$(cd "$(dirname "$0")/../.." && pwd)/bin"
exec unshare -rn bash -c '
  ip link set lo up
  [ -n "'"$NETEM"'" ] && tc qdisc add dev lo root netem '"$NETEM"'
  "'"$BIN"'/echouas" -listen 127.0.0.1:5090 -stats 0 2>/dev/null & P=$!
  sleep 0.5
  timeout 300 "'"$BIN"'/sipsim" '"$SIM"'; RC=$?
  kill -INT $P
  for i in 1 2 3 4 5; do kill -0 $P 2>/dev/null || break; sleep 1; done
  kill -KILL $P 2>/dev/null
  exit $RC'
