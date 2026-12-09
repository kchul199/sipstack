#!/usr/bin/env bash
# VBG-025: our bot engine clients against servers built on other people's
# libraries. Runs on this computer, no Docker:
#   bot server <- vbgw-media -bot <- vbgw -bot <- call_bot.py (SIP caller, fake agent)
# Writes only counts and verdicts to test/interop/out/summary.txt.
#
#   ./run_interop.sh                     gRPC: official grpcio server (makes .venv, installs grpcio and grpcio-tools once)
#   BOT_IMPL=websockets ./run_interop.sh  WebSocket: Python websockets server (installs websockets once)
#   BOT_IMPL=go ./run_interop.sh          gRPC with the Go test bot engine (checks this script itself)
#   BOT_IMPL=go-ws ./run_interop.sh       WebSocket with the Go test bot engine
#   BOT_TLS=1 ...                         any of the above over TLS (wss://, grpcs://) with a test CA and
#                                         client certificates the bot server requires (BTL-010, BTL-003, BTL-004)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
OUT=out; mkdir -p "$OUT" .bin
TOKEN=interop-t0k
SIG=5297 AGENT=5298 MEDIA=127.0.0.1:7073
IMPL=${BOT_IMPL:-grpcio}
TLS=${BOT_TLS:-0}
case "$IMPL" in
  grpcio|go) BOT=127.0.0.1:50051; URL="grpc://$BOT" ;;
  websockets|go-ws) BOT=127.0.0.1:8090; URL="ws://$BOT/v0/session" ;;
  *) echo "BOT_IMPL: grpcio, websockets, go or go-ws"; exit 2 ;;
esac
PYTLS=() GOTLS=() MEDIATLS=() CALLTLS=()
if [ "$TLS" = 1 ]; then
  URL=${URL/#ws:/wss:}; URL=${URL/#grpc:/grpcs:}
  C=$OUT/certs
  PYTLS=(--tls-cert "$C/bot.pem" --tls-key "$C/bot-key.pem" --tls-client-ca "$C/ca.pem")
  GOTLS=(-tls-cert "$C/bot.pem" -tls-key "$C/bot-key.pem" -tls-client-ca "$C/ca.pem")
  MEDIATLS=(-bot-ca "$C/ca.pem" -bot-cert "$C/media.pem" -bot-key "$C/media-key.pem")
  CALLTLS=(--tls)
fi
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

echo "== 빌드"
(cd "$ROOT" && go build -o test/interop/.bin/vbgw ./cmd/vbgw && go build -o test/interop/.bin/vbgw-media ./cmd/vbgw-media \
  && go build -o test/interop/.bin/botengine ./test/botengine/cmd/botengine && go build -o test/interop/.bin/mkcert ./tools/mkcert)
if [ "$TLS" = 1 ]; then
  echo "== 시험용 CA, 봇 서버 인증서(127.0.0.1), vbgw-media 클라이언트 인증서"
  rm -rf "$C"
  .bin/mkcert -dir "$C" -ca && .bin/mkcert -dir "$C" -name bot -san 127.0.0.1,localhost && .bin/mkcert -dir "$C" -name media -san vbgw-media.lab
fi

: > "$OUT/bot.jsonl"
venv() {
  if [ ! -x .venv/bin/python ]; then
    echo "== Python 가상환경 (처음 한 번)"
    python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
  fi
}
case "$IMPL" in
  go)
    TRANSPORT=grpc
    .bin/botengine -ws "" -grpc "$BOT" ${GOTLS[@]+"${GOTLS[@]}"} -token "$TOKEN" -mode bridge -transfer "sip:agent@127.0.0.1:$AGENT" >"$OUT/bot.jsonl" 2>"$OUT/bot.log" &
    pids+=($!) ;;
  go-ws)
    TRANSPORT=ws
    .bin/botengine -ws "$BOT" -grpc "" ${GOTLS[@]+"${GOTLS[@]}"} -token "$TOKEN" -mode bridge -transfer "sip:agent@127.0.0.1:$AGENT" >"$OUT/bot.jsonl" 2>"$OUT/bot.log" &
    pids+=($!) ;;
  grpcio)
    TRANSPORT=grpcio
    venv
    .venv/bin/python -c "import grpc, grpc_tools" 2>/dev/null || { echo "== grpcio 설치 (처음 한 번)"; .venv/bin/pip install --quiet "grpcio>=1.68,<2" "grpcio-tools>=1.68,<2"; }
    .venv/bin/python -c "import grpc; print('grpcio', grpc.__version__)"
    .venv/bin/python grpcio_bot.py --listen "$BOT" ${PYTLS[@]+"${PYTLS[@]}"} --token "$TOKEN" --transfer "sip:agent@127.0.0.1:$AGENT" --mode bridge >"$OUT/bot.jsonl" 2>"$OUT/bot.log" &
    pids+=($!) ;;
  websockets)
    TRANSPORT=websockets
    venv
    .venv/bin/python -c "import websockets.asyncio.server" 2>/dev/null || { echo "== websockets 설치 (처음 한 번)"; .venv/bin/pip install --quiet "websockets>=13,<16"; }
    .venv/bin/python -c "import websockets; print('websockets', websockets.__version__)"
    .venv/bin/python ws_bot.py --listen "$BOT" ${PYTLS[@]+"${PYTLS[@]}"} --token "$TOKEN" --transfer "sip:agent@127.0.0.1:$AGENT" --mode bridge >"$OUT/bot.jsonl" 2>"$OUT/bot.log" &
    pids+=($!) ;;
esac
for i in $(seq 1 50); do (echo >"/dev/tcp/${BOT%:*}/${BOT#*:}") 2>/dev/null && break; sleep 0.2; done

echo "== vbgw-media, vbgw"
.bin/vbgw-media -listen "$MEDIA" -media-ip 127.0.0.1 -rtp-min 46700 -rtp-max 46799 -bot "$URL" ${MEDIATLS[@]+"${MEDIATLS[@]}"} -bot-token "$TOKEN" -bot-probe 0 -stats 2s \
  >"$OUT/media.stats.jsonl" 2>"$OUT/media.log" &
pids+=($!)
sleep 0.5
.bin/vbgw -listen "127.0.0.1:$SIG" -media "$MEDIA" -bot -log off -stats 2s >"$OUT/vbgw.stats.jsonl" 2>"$OUT/vbgw.log" &
pids+=($!)
# vbgw listens only after its media process is connected: wait for it (a fixed sleep was too short on a busy Mac, 20261202)
for i in $(seq 1 100); do grep -q "vbgw listening" "$OUT/vbgw.log" 2>/dev/null && break; sleep 0.1; done
grep -q "vbgw listening" "$OUT/vbgw.log" || { echo "vbgw 가 10초 안에 뜨지 않았다:"; tail -3 "$OUT/vbgw.log"; exit 1; }
sleep 0.2

echo "== 호 두 개 (브리지 전환, 봇이 끊음)"
set +e
python3 -I call_bot.py --sig "$SIG" --agent "$AGENT" --bot-log "$OUT/bot.jsonl" --transport "$TRANSPORT" ${CALLTLS[@]+"${CALLTLS[@]}"} | tee "$OUT/summary.txt"
rc=${PIPESTATUS[0]}
set -e
sleep 2.5
{
  echo
  echo "봇 연결: $URL"
  echo "봇 서버: $(head -1 "$OUT/bot.log" 2>/dev/null | sed 's/listening on [^ ]* //')"
  echo "미디어 마지막 통계: $(grep '"calls"' "$OUT/media.stats.jsonl" | tail -1)"
  echo "봇 통계: $(grep '"bot_sessions"' "$OUT/media.stats.jsonl" | tail -1)"
} | tee -a "$OUT/summary.txt"
echo
echo "결과: $OUT/summary.txt (공유 가능, 번호 없음). 종료 코드 $rc"
exit "$rc"
