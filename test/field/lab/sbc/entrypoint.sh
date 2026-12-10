#!/bin/sh
# 사용: entrypoint.sh <SBC IP> <Asterisk IP:port> <echobot IP:port>
# rtpengine 을 사용자 공간 모드(--table=-1, 커널 모듈 없음)로 띄우고 Kamailio 를 앞에서 실행한다.
set -eu
SBC_IP=$1; PBX=$2; BOT=$3
rtpengine --interface="$SBC_IP" --listen-ng=127.0.0.1:2223 --port-min=30000 --port-max=30199 \
  --table=-1 --foreground --log-stderr --log-level=6 &
sleep 1
exec kamailio -DD -E -f /etc/kamailio/kamailio.cfg -l "udp:$SBC_IP:5060" \
  -A "PBX_ADDR=\"$PBX\"" -A "BOT_ADDR=\"$BOT\"" -A "PBX_IP=\"${PBX%:*}\"" -A "BOT_IP=\"${BOT%:*}\""
