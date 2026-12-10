#!/usr/bin/env bash
# Browser lab (DTL-010, WSK-013, ICE-017): echobot and the vbgw bot path
# over WSS with ICE-lite and DTLS-SRTP, the test page on a local web server,
# and the RTP capture judged afterwards.
#   test/webrtc/lab.sh up        build, certificates, start everything, print the steps
#   test/webrtc/lab.sh judge     read the capture: SRTP vs plain RTP by size
#   test/webrtc/lab.sh down      stop what up started
# MEDIA_IP (default 127.0.0.1) is the address the browser sends RTP to: use
# the Mac's LAN address when the browser runs on another machine.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
W=${W:-/tmp/browserlab}
MEDIA_IP=${MEDIA_IP:-127.0.0.1}
ORIGIN=http://localhost:8000
export PATH=$PATH:/usr/local/go/bin

up() {
  mkdir -p "$W/c" "$W/cdr"
  go build -o "$W/" ./cmd/echobot ./cmd/vbgw ./cmd/vbgw-media ./test/botengine/cmd/botengine ./tools/mkcert
  [ -s "$W/c/server.pem" ] || { "$W/mkcert" -dir "$W/c" -ca >/dev/null; "$W/mkcert" -dir "$W/c" -name server -san 127.0.0.1,localhost >/dev/null; }
  : > "$W/pids"
  start() { local n=$1; shift; "$@" >"$W/$n.log" 2>&1 & echo $! >> "$W/pids"; }
  # echobot: echo path, RTP 40000-40099
  start echobot "$W/echobot" -listen 127.0.0.1:5360 -media-ip "$MEDIA_IP" -rtp-min 40000 -rtp-max 40099 \
    -wss-listen 127.0.0.1:5295 -tls-cert "$W/c/server.pem" -tls-key "$W/c/server-key.pem" -ws-origins "$ORIGIN" -stats 0
  # vbgw bot path: bot engine (echo), vbgw-media (RTP 30000-30099), vbgw with WSS, ICE-lite, DTLS
  start botengine "$W/botengine" -ws 127.0.0.1:8090 -grpc "" -token labtoken
  sleep 0.3
  start vbgw-media "$W/vbgw-media" -listen 127.0.0.1:7074 -media-ip "$MEDIA_IP" -rtp-min 30000 -rtp-max 30099 \
    -bot ws://127.0.0.1:8090/v0/session -bot-token labtoken -admin 127.0.0.1:9191 -drain 0
  sleep 0.3
  start vbgw "$W/vbgw" -listen 127.0.0.1:5361 -media 127.0.0.1:7074 -bot -ice -dtls accept \
    -wss-listen 127.0.0.1:5296 -tls-cert "$W/c/server.pem" -tls-key "$W/c/server-key.pem" -ws-origins "$ORIGIN" \
    -admin 127.0.0.1:9190 -cdr-dir "$W/cdr" -drain 0
  start http python3 -m http.server -d test/webrtc --bind 127.0.0.1 8000
  sleep 1.5
  for a in 127.0.0.1:9191 127.0.0.1:9190; do printf '%s /readyz: ' "$a"; curl -s "http://$a/readyz" || echo down; done
  cat <<EOF

Browser lab is up (logs and capture in $W).
1. In Chrome open https://127.0.0.1:5295 and https://127.0.0.1:5296 once and accept the certificate
   (or trust $W/c/ca.pem).
2. Start the capture in another terminal (needs sudo):
     sudo tcpdump -i lo0 -w $W/rtp.pcap 'udp and (portrange 40000-40099 or portrange 30000-30099)'
   (with MEDIA_IP set to the LAN address use -i en0)
3. Echo path:  http://localhost:8000/#url=wss://127.0.0.1:5295&target=sip:echo@127.0.0.1
   Bot path:   http://localhost:8000/#url=wss://127.0.0.1:5296&target=sip:bot@127.0.0.1
   Press Call, speak for about 20 seconds (you should hear yourself), press Hang up.
   The page log should show: confirmed, ice connected, peer connection connected, ended.
4. Stop tcpdump (Ctrl-C), then: test/webrtc/lab.sh judge
5. test/webrtc/lab.sh down
EOF
}

judge() {
  [ -s "$W/rtp.pcap" ] || { echo "no capture at $W/rtp.pcap"; exit 2; }
  # PCMU 20 ms: plain RTP is 12 + 160 = 172 bytes of UDP payload, SRTP adds the 10-byte tag: 182.
  # DTLS records are 20..63 in the first byte, STUN 0..3.
  tcpdump -nn -r "$W/rtp.pcap" -x 2>/dev/null | python3 -I -c '
import re, sys, collections
pkts, cur = [], None
for line in sys.stdin:
    if re.match(r"^\d", line):
        m = re.search(r"length (\d+)$", line.strip())
        cur = [int(m.group(1)) if m else -1, ""]
        pkts.append(cur)
    elif cur is not None:
        cur[1] += "".join(line.split(":", 1)[1].split()) if ":" in line else ""
kinds = collections.Counter()
for n, hx in pkts:
    b = bytes.fromhex(hx)
    ihl = (b[0] & 15) * 4 if b and b[0] >> 4 == 4 else 40
    p = b[ihl + 8:]
    if not p:
        continue
    f = p[0]
    if f <= 3: kinds["stun"] += 1
    elif 20 <= f <= 63: kinds["dtls"] += 1
    elif 128 <= f <= 191 and len(p) > 1 and 192 <= p[1] <= 223: kinds["rtcp"] += 1
    elif 128 <= f <= 191 and n == 182: kinds["srtp 182"] += 1
    elif 128 <= f <= 191 and n == 172: kinds["PLAIN RTP 172"] += 1
    elif 128 <= f <= 191: kinds["rtp other size %d" % n] += 1
    else: kinds["other"] += 1
for k, v in sorted(kinds.items()): print("%-22s %d" % (k, v))
plain = kinds["PLAIN RTP 172"]
print("PASS: no plain RTP" if plain == 0 and kinds["srtp 182"] > 0 else "FAIL: plain RTP %d, SRTP %d" % (plain, kinds["srtp 182"]))
'
  echo; grep -h '"cause"' "$W"/cdr/*.jsonl 2>/dev/null | sed -E 's/.*"cause":"([a-z_]*)".*"media":(\{[^}]*\}).*/cause=\1 media=\2/' | tail -5
}

down() {
  [ -s "$W/pids" ] && kill $(cat "$W/pids") 2>/dev/null || true
  : > "$W/pids"; echo "stopped"
}

case "${1:-}" in up) up ;; judge) judge ;; down) down ;; *) echo "usage: $0 up|judge|down" >&2; exit 2 ;; esac
