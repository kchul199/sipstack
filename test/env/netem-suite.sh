#!/bin/bash
# Fault suite: runs the stack's echo UAS against sipsim under several netem
# conditions, one JSON line per case. usage: netem-suite.sh > result.txt
cd "$(dirname "$0")/../.." || exit 1
run() {
  echo "### netem=[$1] sim=[$2]"
  timeout 400 test/env/netem.sh "$1" "$2" | head -1
}
run ""                                          "-scenario call -cps 500 -duration 10s -hold 1s"
run "loss 5%"                                   "-scenario call -cps 100 -duration 20s -hold 1s"
run "delay 100ms 50ms loss 5%"                  "-scenario call -cps 50 -duration 10s -hold 1s"
run "loss 30%"                                  "-scenario options -cps 100 -duration 15s"
run "delay 300ms 200ms reorder 25% loss 2%"     "-scenario call -cps 50 -duration 10s -hold 1s"
run "duplicate 20%"                             "-scenario call -cps 100 -duration 10s -hold 1s"
run ""                                          "-scenario storm -cps 20 -duration 3s -dup 10"
