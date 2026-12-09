#!/usr/bin/env bash
# 장비 IP 만 주면 이 Mac 의 NIC 와 IP 를 찾아 env.sh 를 만들고 preflight 까지 돌린다.
# 사용: ./setup.sh <장비 SIP IP> [장비 미디어 IP]
#   예: ./setup.sh 10.20.30.40
# 이미 env.sh 가 있으면 덮어쓰지 않는다 (지우고 다시 실행하거나 직접 수정).
set -eu
cd "$(dirname "$0")"
PBX=${1:-}
MEDIA=${2:-}
if ! echo "$PBX" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
  echo "사용: $0 <장비 SIP IPv4> [장비 미디어 IPv4]"; exit 2
fi
if [ -f env.sh ]; then
  echo "env.sh 가 이미 있다. 그대로 점검만 한다 (새로 만들려면 env.sh 를 지우고 다시 실행)."
else
  OS=$(uname -s)
  if [ "$OS" = Darwin ]; then
    IFACE=$(route -n get "$PBX" 2>/dev/null | awk '/interface:/{print $2}')
    OURIP=$(ipconfig getifaddr "$IFACE" 2>/dev/null || true)
  else
    IFACE=$(ip route get "$PBX" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' | head -1)
    OURIP=$(ip -4 addr show "$IFACE" 2>/dev/null | awk '/inet /{sub("/.*","",$2); print $2; exit}')
  fi
  if [ -z "${IFACE:-}" ] || [ -z "${OURIP:-}" ]; then
    echo "장비($PBX)로 가는 NIC 또는 이 컴퓨터의 IP 를 찾지 못했다."
    echo "장비와 같은 망에 연결되어 있는지(와이파이, 유선, VPN) 확인한 뒤 다시 실행하거나, env.sh.example 을 복사해서 직접 채운다."
    exit 1
  fi
  case "$IFACE" in
    utun*|ppp*|tun*|tap*) echo "참고: 경로가 VPN 인터페이스($IFACE)를 지난다. RTP 가 같은 경로로 오가는지 장비 담당자에게 확인한다." ;;
  esac
  sed -e "s|^PBX_IP=\"\"|PBX_IP=\"$PBX\"|" \
      -e "s|^PBX_MEDIA_IP=\"\"|PBX_MEDIA_IP=\"$MEDIA\"|" \
      -e "s|^OUR_IP=\"\"|OUR_IP=\"$OURIP\"|" \
      -e "s|^IFACE=\"\"|IFACE=\"$IFACE\"|" env.sh.example > env.sh
  echo "env.sh 생성: 장비=$PBX, 이 Mac=$OURIP ($IFACE)"
  echo "  장비 트렁크 목적지는 $OURIP:5090/UDP 로 설정한다."
fi
echo
exec ./preflight.sh
