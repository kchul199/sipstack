#!/usr/bin/env bash
# echobot 을 시험 설정으로 실행하고 로그와 통계를 증빙 폴더에 남긴다.
# Ctrl-C 를 누르면 echobot 에 SIGTERM 을 보내 남은 통화에 BYE 를 보내고 정리한다.
set -eu
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
. ./env.sh
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }

STAMP=$(date +%Y%m%d-%H%M%S)
EV="$PWD/evidence/$STAMP"
mkdir -p "$EV"
ln -sfn "$EV" evidence/latest
(cd "$ROOT" && go build -o bin/echobot ./cmd/echobot)

CMD=("$ROOT/bin/echobot"
  -listen "$OUR_IP:$SIP_PORT" -media-ip "$OUR_IP"
  -rtp-min "$RTP_MIN" -rtp-max "$RTP_MAX"
  -trusted-peers "$PBX_IP/32" -src-exempt "$PBX_IP/32"
  -session-expires "${SESSION_EXPIRES:-0}"
  -tone "${TONE_FRAMES:-50}" -jitter "${JITTER:-3}"
  -log debug -stats 10s -admin 127.0.0.1:9090
  -shards 2 -grace 5s)

{
  echo "시작: $(date '+%Y-%m-%d %H:%M:%S %z')"
  echo "호스트: $(uname -srm)"
  echo "go: $(go version)"
  if git -C "$ROOT" rev-parse HEAD >/dev/null 2>&1; then echo "git: $(git -C "$ROOT" rev-parse HEAD) $(git -C "$ROOT" status --porcelain | wc -l | tr -d ' ') 변경 파일"; else echo "git: 저장소 아님"; fi
  echo "echobot sha256: $(sha "$ROOT/bin/echobot" | awk '{print $1}')"
  echo "명령: ${CMD[*]}"
  echo "PBX_IP=$PBX_IP PBX_MEDIA_IP=${PBX_MEDIA_IP:-} OUR_IP=$OUR_IP IFACE=$IFACE"
} > "$EV/run-info.txt"
cp ./env.sh "$EV/env.sh.used"

"${CMD[@]}" 2>"$EV/echobot.log.jsonl" >"$EV/echobot.stats.jsonl" &
PID=$!
echo "$PID" > "$EV/echobot.pid"

stop() {
  echo
  echo "종료 신호를 받았다. echobot 이 남은 통화에 BYE 를 보내고 정리한다 (최대 약 10초)..."
  kill -TERM "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
  echo "종료 시각: $(date '+%Y-%m-%d %H:%M:%S %z')" >> "$EV/run-info.txt"
  echo "echobot 종료. 다음: ./capture.sh 를 Ctrl-C 로 멈춘 뒤 ./collect.sh finish"
  exit 0
}
trap stop INT TERM

for i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS http://127.0.0.1:9090/readyz >/dev/null 2>&1; then READY=1; break; fi
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "echobot 이 바로 종료했다. 원인:"; head -5 "$EV/echobot.log.jsonl"; exit 1
  fi
  sleep 0.5
done
echo "echobot 실행 중 (PID $PID)"
echo "  SIP 수신 주소 : $OUR_IP:$SIP_PORT/UDP   (장비의 트렁크 목적지로 설정)"
echo "  허용 장비     : $PBX_IP/32 (-trusted-peers)"
echo "  RTP 포트      : $RTP_MIN-$RTP_MAX"
echo "  증빙 폴더     : $EV"
echo "  실시간 보기   : ./watch.sh     지표 스냅샷: ./collect.sh snap 이름"
echo "  종료          : Ctrl-C"
wait "$PID" || true
echo "echobot 이 종료했다 (코드 $?). 로그 마지막 줄:"
tail -3 "$EV/echobot.log.jsonl"
