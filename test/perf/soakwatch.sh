#!/usr/bin/env bash
# Watch a running soak (minisoak.sh or the 24-hour run) from another terminal.
# Read-only: it reads OUT/soak.csv and OUT/load.jsonl and the processes' CPU
# and RSS, and redraws every SEC seconds. Ctrl-C to stop; the soak goes on.
#   test/perf/soakwatch.sh [OUT] [SEC]     # defaults /tmp/minisoak, 10
set -uo pipefail
OUT=${1:-${OUT:-/tmp/minisoak}}; SEC=${2:-10}
[ -d "$OUT" ] || { echo "no soak directory: $OUT" >&2; exit 2; }
while :; do
  clear 2>/dev/null || printf '\033[2J\033[H'
  echo "soak $OUT   $(date '+%H:%M:%S')   (every ${SEC}s, Ctrl-C to stop)"
  if [ -s "$OUT/soak.csv" ]; then
    first=$(sed -n 2p "$OUT/soak.csv" | cut -d, -f1)
    echo "first scrape $first, rows $(( $(wc -l < "$OUT/soak.csv") - 1 ))"
    echo
    # newest row per target, columns by header name
    awk -F, 'NR==1{for(i=1;i<=NF;i++)h[i]=$i; n=NF; next}
             {last[$2]=$0}
             END{printf "%-8s %8s %8s %7s %6s %6s %6s %6s\n","target","gorout","heapMB","fds","calls","ports","bots","tcp"
                 for(t in last){split(last[t],v,","); for(i=1;i<=n;i++)c[h[i]]=v[i]
                   name=(t ~ /5393/)?"vbgw":(t ~ /5394/)?"media":t
                   calls=(c["vbgw_calls"]!="")?c["vbgw_calls"]:c["vbgw_media_calls"]
                   printf "%-8s %8s %8.1f %7s %6s %6s %6s %6s\n",name,c["go_goroutines"],c["go_heap_live_bytes"]/1048576,c["process_open_fds"],calls,c["vbgw_media_ports_in_use"],c["vbgw_bot_sessions"],c["sip_tcp_connections"]}
                 print "(newest row, time " v[1] ")"}' "$OUT/soak.csv"
  else
    echo "soak.csv not written yet"
  fi
  echo
  if [ -s "$OUT/load.jsonl" ]; then echo "load: $(tail -1 "$OUT/load.jsonl")"; else echo "load: no progress line yet (sipsim prints every 60s)"; fi
  echo
  ps -axo pid,%cpu,rss,etime,command | awk 'NR==1{printf "%6s %6s %8s %12s %s\n","pid","cpu%","rssMB","elapsed","proc"; next}
    $5 ~ /bin\/(vbgw|vbgw-media|botengine|sipsim)$/ {n=split($5,p,"/"); printf "%6s %6s %8.1f %12s %s\n",$1,$2,$3/1024,$4,p[n]}'
  if [ -s "$OUT/verdict.json" ]; then echo; echo "finished: verdict.json"; cat "$OUT/verdict.json"; exit 0; fi
  sleep "$SEC"
done
