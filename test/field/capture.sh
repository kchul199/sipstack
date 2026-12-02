#!/usr/bin/env bash
# 장비와 오가는 SIP 와 RTP 를 pcap 으로 저장한다. sudo 암호를 묻는다. Ctrl-C 로 멈춘다.
# 주의: pcap 에는 통화 음성과 실제 전화번호가 그대로 들어 있다. 이 컴퓨터 밖으로 보내지 않는다.
set -eu
cd "$(dirname "$0")"
. ./env.sh
[ -e evidence/latest ] || { echo "먼저 ./run.sh 를 실행해 증빙 폴더를 만든다"; exit 1; }
EV=$(cd evidence/latest && pwd -P)
HOSTS="host $PBX_IP"
[ -n "${PBX_MEDIA_IP:-}" ] && HOSTS="(host $PBX_IP or host $PBX_MEDIA_IP)"
FILTER="$HOSTS and (udp port $SIP_PORT or udp portrange $RTP_MIN-$RTP_MAX or icmp)"
echo "NIC: $IFACE"
echo "필터: $FILTER"
echo "파일: $EV/capture.pcap"
echo "통화 시험을 마친 뒤 Ctrl-C 로 멈춘다."
exec sudo tcpdump -i "$IFACE" -s 0 -n -U -Z "$USER" -w "$EV/capture.pcap" "$FILTER"
