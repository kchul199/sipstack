#!/usr/bin/env bash
# 시험 전 점검. 하나라도 [FAIL] 이면 고친 뒤 다시 돌린다.
set -u
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
if [ ! -f ./env.sh ]; then echo "env.sh 가 없다: cp env.sh.example env.sh 후 값을 채운다"; exit 2; fi
. ./env.sh
fail=0
ok()   { printf '  [OK]   %s\n' "$*"; }
ng()   { printf '  [FAIL] %s\n' "$*"; fail=1; }
warn() { printf '  [WARN] %s\n' "$*"; }
OS=$(uname -s)

echo "1. 설정값"
for v in PBX_IP OUR_IP IFACE SIP_PORT RTP_MIN RTP_MAX; do
  eval "val=\${$v:-}"
  if [ -z "$val" ]; then ng "$v 가 비어 있다 (env.sh)"; fi
done
ipre='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
for v in PBX_IP OUR_IP; do
  eval "val=\${$v:-}"
  if [ -n "$val" ] && ! echo "$val" | grep -Eq "$ipre"; then ng "$v 형식이 IPv4 가 아니다"; fi
done
[ "$fail" = 1 ] && { echo "설정을 고친 뒤 다시 실행"; exit 1; }
if [ "$RTP_MIN" -lt 1024 ] || [ "$RTP_MAX" -le "$RTP_MIN" ]; then ng "RTP 범위가 1024 이상이고 MIN<MAX 여야 한다"; else ok "RTP 범위 $RTP_MIN-$RTP_MAX ($((RTP_MAX-RTP_MIN+1))개 포트, 동시 호 약 $(((RTP_MAX-RTP_MIN+1)/2))개)"; fi

echo "2. 네트워크"
if ifconfig "$IFACE" 2>/dev/null | grep -q "inet $OUR_IP "; then ok "$IFACE 에 OUR_IP 가 붙어 있다"; else ng "$IFACE 에 OUR_IP 가 없다 (ifconfig $IFACE 확인)"; fi
if [ "$OS" = Darwin ]; then
  via=$(route -n get "$PBX_IP" 2>/dev/null | awk '/interface:/{print $2}')
else
  via=$(ip route get "$PBX_IP" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' | head -1)
fi
if [ "$via" = "$IFACE" ]; then ok "장비로 가는 경로가 $IFACE 를 지난다"; else ng "장비로 가는 경로의 NIC 가 '$via' 이다 ($IFACE 가 아님). VPN 이나 다른 NIC 가 먼저 잡혔을 수 있다"; fi
if [ "$OS" = Darwin ]; then ping -c 2 -t 4 "$PBX_IP" >/dev/null 2>&1; else ping -c 2 -w 4 "$PBX_IP" >/dev/null 2>&1; fi
if [ $? -eq 0 ]; then ok "장비에 ping 응답"; else warn "ping 응답 없음 (ICMP 를 막은 장비일 수 있다. 치명적이지 않다)"; fi
if [ -n "$(lsof -nP -iUDP:"$SIP_PORT" 2>/dev/null)" ]; then ng "UDP $SIP_PORT 를 이미 쓰는 프로세스가 있다 (lsof -nP -iUDP:$SIP_PORT)"; else ok "UDP $SIP_PORT 비어 있음"; fi

echo "3. 도구"
if command -v go >/dev/null 2>&1; then ok "$(go version)"; else ng "go 가 없다 (brew install go)"; fi
if command -v python3 >/dev/null 2>&1; then ok "python3 있음 (분석기 사용)"; else ng "python3 가 없다"; fi
if command -v tcpdump >/dev/null 2>&1; then ok "tcpdump 있음 (capture.sh 에서 sudo 암호를 묻는다)"; else ng "tcpdump 가 없다"; fi
if command -v curl >/dev/null 2>&1; then ok "curl 있음"; else warn "curl 없음: 지표 스냅샷을 못 뜬다"; fi
if (cd "$ROOT" && go build -o bin/echobot ./cmd/echobot) 2>/tmp/field_build.err; then ok "echobot 빌드 성공 ($ROOT/bin/echobot)"; else ng "echobot 빌드 실패: $(head -3 /tmp/field_build.err)"; fi
if [ -x "$ROOT/bin/echobot" ]; then
  for f in trusted-peers advertise session-expires media-ip admin rx-timeout; do
    if "$ROOT/bin/echobot" -h 2>&1 | grep -q -- "-$f"; then :; else ng "echobot 에 -$f 옵션이 없다 (소스 버전 확인)"; fi
  done
fi

echo "4. macOS 방화벽"
if [ "$OS" = Darwin ]; then
  st=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)
  case "$st" in
    *"disabled"*) ok "방화벽 꺼져 있음" ;;
    *) warn "방화벽 켜짐. 처음 실행하면 '수신 연결 허용' 창이 뜬다. 허용하지 않으면 장비의 INVITE 가 닿지 않는다."
       warn "  미리 허용: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add $ROOT/bin/echobot && sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp $ROOT/bin/echobot" ;;
  esac
else
  ok "macOS 가 아니다: 호스트 방화벽(ufw, firewalld)에서 UDP $SIP_PORT 와 $RTP_MIN-$RTP_MAX 를 열었는지 직접 확인"
fi

echo "5. 증빙 폴더"
mkdir -p evidence && [ -w evidence ] && ok "$(pwd)/evidence 에 쓸 수 있다" || ng "evidence 폴더에 쓸 수 없다"

echo
if [ "$fail" = 0 ]; then echo "점검 통과. 다음: ./run.sh (터미널 1), ./capture.sh (터미널 2)"; else echo "[FAIL] 항목을 고친 뒤 다시 실행"; fi
exit $fail
