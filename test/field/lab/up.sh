#!/usr/bin/env bash
# 로컬 Asterisk 랩을 올리고 캡처를 시작한다. 소프트폰이 같은 Mac 이 아니면 LAB_EXTERNAL_IP=<이 Mac 의 LAN IP> ./up.sh
set -eu
cd "$(dirname "$0")"
FIELD=$(cd .. && pwd)
command -v docker >/dev/null 2>&1 || { echo "docker 가 없다. OrbStack 또는 Docker Desktop 을 설치한다"; exit 1; }
docker info >/dev/null 2>&1 || { echo "docker 데몬에 연결할 수 없다. OrbStack(또는 Docker Desktop)을 켠다"; exit 1; }

if [ -e "$FIELD/evidence/latest/run-info.txt" ] && ! grep -q '종료 시각' "$FIELD/evidence/latest/run-info.txt"; then
  echo "주의: 이전 실행($(basename "$(cd "$FIELD/evidence/latest" && pwd -P)"))이 ./down.sh 로 마감되지 않았다. 그 로그와 요약을 남기려면 먼저 ./down.sh 를 실행한다."
  printf "그래도 새로 올릴까? [y/N] "; read -r yn; [ "$yn" = y ] || exit 1
fi
export LAB_EXTERNAL_IP=${LAB_EXTERNAL_IP:-127.0.0.1}
# LAB_SBC=1: Asterisk 와 echobot 사이에 SBC(Kamailio + rtpengine)를 둔다 (docker-compose.sbc.yml)
TRUNK_TRANSPORT=transport-udp; TRUNK_MEDIA_ENC=no
if [ "${LAB_FS:-0}" = 1 ]; then
  # LAB_FS=1: Asterisk 자리에 FreeSWITCH, VBGW 는 UDP+TLS·SRTP+등록+freeswitch 프로파일 (M6 S2, docker-compose.fs.yml, field-test-m3.md 20장)
  MODE=fs; ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml -f docker-compose.fs.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090
  mkdir -p certs
elif [ "${LAB_M5:-0}" = 1 ]; then
  # LAB_M5=1: LAB_VBGW=1 에 등록(Outbound)과 asterisk 프로파일을 켠다 (M5 S5, docker-compose.m5.yml, field-test-m3.md 19장)
  MODE=m5; ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml -f docker-compose.m5.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090
elif [ "${LAB_SECURE:-0}" = 1 ]; then
  # LAB_SECURE=1: LAB_VBGW=1 에 TLS(Asterisk 5061 <-> vbgw 5091)와 SDES-SRTP 를 켠다 (M5, docker-compose.secure.yml)
  MODE=secure; ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml -f docker-compose.secure.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR='172.29.77.20:5091\;transport=tls'
  TRUNK_TRANSPORT=transport-tls; TRUNK_MEDIA_ENC=sdes
  DEFAULT_SECURE_AGENT='sip:{user}@172.29.77.10:5061;transport=tls'
  export LAB_SECURE_AGENT="${LAB_SECURE_AGENT-$DEFAULT_SECURE_AGENT}"
  mkdir -p certs
elif [ "${LAB_VBGW:-0}" = 1 ]; then
  # LAB_VBGW=1: echobot 자리에 vbgw(시그널링 .20) + vbgw-media(미디어 .21)를 올린다. 7000 호를 상담사 1002 로 B2BUA 브리지
  #             LAB_VBGW_AGENT= ./up.sh 처럼 빈 값을 주면 B2BUA 없이 에코로 받는다 (docker-compose.vbgw.yml)
  MODE=vbgw; ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090
elif [ "${LAB_PROXY:-0}" = 1 ]; then
  # LAB_PROXY=1: echobot 자리에 우리 sipproxy, 그 뒤에 echobot 두 대 (M4 S5-06, docker-compose.proxy.yml). 72XX, 7000 으로 포킹 시험
  MODE=proxy; ENVF=lab-proxy.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.proxy.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090
  if [ "${LAB_HIDE:-0}" = 1 ]; then
    # LAB_HIDE=1: sipproxy 를 은닉 모드와 PBX 트렁크 상한 1 로 (SBC-028, docker-compose.hide.yml, field-test-m3.md 19장)
    MODE=hide; COMPOSE+=(-f docker-compose.hide.yml)
    if [ ! -f m5/hide.key ]; then
      (umask 077; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > m5/hide.key; echo >> m5/hide.key)
    fi
  fi
elif [ "${LAB_HA:-0}" = 1 ]; then
  # LAB_HA=1: echobot 자리에 Kamailio dispatcher, 그 뒤에 VBGW 두 쌍 (M4 S5-06, HAA-007, docker-compose.ha.yml)
  MODE=ha; ENVF=lab-ha.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.ha.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090; TRUNK_MATCH=172.29.77.20,172.29.77.40,172.29.77.42
elif [ "${LAB_DNS:-0}" = 1 ]; then
  # LAB_DNS=1: dnsmasq 를 더하고 echobot 이 이름(sip:1001@pbx.lab)으로 전화를 건다 (docker-compose.dns.yml)
  MODE=dns; ENVF=lab.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.dns.yml)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090
elif [ "${LAB_SBC:-0}" = 1 ]; then
  MODE=sbc; ENVF=lab-sbc.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.sbc.yml)
  TRUNK_IP=172.29.77.30; TRUNK_ADDR=172.29.77.30:5060
else
  MODE=direct; ENVF=lab.env; COMPOSE=(docker compose)
  TRUNK_IP=172.29.77.20; TRUNK_ADDR=172.29.77.20:5090
fi
sed -e "s|__EXTERNAL_IP__|$LAB_EXTERNAL_IP|g" -e "s|__TRUNK_IP__|$TRUNK_IP|g" -e "s|__TRUNK_ADDR__|$TRUNK_ADDR|g" \
  -e "s|__TRUNK_MATCH__|${TRUNK_MATCH:-$TRUNK_IP}|g" \
  -e "s|__TRUNK_TRANSPORT__|$TRUNK_TRANSPORT|g" -e "s|__TRUNK_MEDIA_ENC__|$TRUNK_MEDIA_ENC|g" \
  asterisk/pjsip.conf.tpl > asterisk/pjsip.conf
if [ "$MODE" = m5 ]; then
  # 트렁크 aor 를 등록형으로: vbgw 가 REGISTER 한 Contact 로 호를 보낸다 (OUT-009)
  python3 - asterisk/pjsip.conf <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("[echobot]\ntype=aor\ncontact=sip:172.29.77.20:5090\n", "[echobot]\ntype=aor\nmax_contacts=1\nremove_existing=yes\nqualify_frequency=0\n")
open(p, "w").write(s)
PY
  grep -q "max_contacts=1" asterisk/pjsip.conf || { echo "pjsip.conf 의 echobot aor 를 바꾸지 못했다"; exit 1; }
fi
if [ "$MODE" = secure ]; then
  cat >> asterisk/pjsip.conf <<'TLS'

; ---- LAB_SECURE=1: vbgw 트렁크용 TLS (인증서는 certs 서비스가 ./certs 에 만든다) ----
[transport-tls]
type=transport
protocol=tls
bind=0.0.0.0:5061
cert_file=/etc/asterisk/certs/pbx.pem
priv_key_file=/etc/asterisk/certs/pbx-key.pem
ca_list_file=/etc/asterisk/certs/ca.pem
method=tlsv1_2
verify_server=yes
verify_client=no
TLS
fi

set -a; . "./$ENVF"; set +a
STAMP=$(date +%Y%m%d-%H%M%S)
EV="$FIELD/evidence/$STAMP"
mkdir -p "$EV"
ln -sfn "$EV" "$FIELD/evidence/latest"
export EVIDENCE_DIR="$EV"

"${COMPOSE[@]}" up -d --build

if [ "$MODE" = fs ]; then
  echo "FreeSWITCH 기동 대기..."
  for i in $(seq 1 60); do
    if docker exec fieldlab-freeswitch fs_cli -x status 2>/dev/null | grep -q UP; then READY=1; break; fi
    sleep 1
  done
  [ "${READY:-0}" = 1 ] || { echo "FreeSWITCH 가 기동하지 않았다. docker logs fieldlab-freeswitch 확인"; exit 1; }
else
echo "Asterisk 기동 대기..."
for i in $(seq 1 40); do
  if docker exec fieldlab-asterisk asterisk -rx "core show uptime" >/dev/null 2>&1; then READY=1; break; fi
  sleep 1
done
[ "${READY:-0}" = 1 ] || { echo "Asterisk 가 기동하지 않았다. docker logs fieldlab-asterisk 확인"; exit 1; }
fi

{
  echo "시작: $(date '+%Y-%m-%d %H:%M:%S %z')"
  echo "호스트: $(uname -srm)"
  echo "docker: $(docker --version)"
  if [ "$MODE" = fs ]; then echo "freeswitch: $(docker exec fieldlab-freeswitch fs_cli -x version 2>/dev/null | head -1 || echo '?')"; else echo "asterisk: $(docker exec fieldlab-asterisk asterisk -V 2>/dev/null || echo '?')"; fi
  if git -C "$FIELD/../.." rev-parse HEAD >/dev/null 2>&1; then echo "git: $(git -C "$FIELD/../.." rev-parse HEAD) $(git -C "$FIELD/../.." status --porcelain | wc -l | tr -d ' ') 변경 파일"; else echo "git: 저장소 아님"; fi
  echo "echobot image: $(docker images --no-trunc -q fieldlab-echobot 2>/dev/null | head -1)"
  echo "echobot sha256: $(docker images --no-trunc -q fieldlab-echobot 2>/dev/null | head -1 | sed 's/^sha256://')"
  echo "구성: 로컬 Asterisk(Docker) 랩, 모드=$MODE, 상대(PBX 역할)=$PBX_IP echobot=$OUR_IP, 소프트폰 외부 주소=$LAB_EXTERNAL_IP"
  if [ "$MODE" = fs ]; then
    echo "fs: FreeSWITCH .10, vbgw UDP 5090 + TLS 5091(Contact ${LAB_FS_CONTACT:-transport}), SRTP optional, 등록 user vbgw, 프로파일 freeswitch"
  fi
  if [ "$MODE" = secure ]; then
    echo "secure: TLS asterisk:5061 <-> vbgw:5091, SRTP=required(SDES), 상담사=$LAB_SECURE_AGENT"
  fi
 if [ "$MODE" = m5 ]; then
    echo "m5: vbgw 가 Asterisk 에 등록(aor echobot, Expires 60, Outbound), 트렁크 프로파일 asterisk"
  fi
  if [ "$MODE" = hide ]; then
    echo "hide: sipproxy -hide-topology, PBX 트렁크 동시 INVITE 상한 1"
  fi
  if [ "$MODE" = vbgw ] || [ "$MODE" = secure ] || [ "$MODE" = m5 ] || [ "$MODE" = fs ]; then
    echo "vbgw: 시그널링=$OUR_IP:$SIP_PORT 미디어=$MEDIA_IP RTP $RTP_MIN-$RTP_MAX 상담사=${LAB_VBGW_AGENT:-(없음: 에코 모드)} 봇엔진=${LAB_BOT_URL}"
  fi
  if [ "$MODE" = proxy ] || [ "$MODE" = hide ]; then
    echo "proxy: sipproxy=$OUR_IP:$SIP_PORT echobot1=$ECHO1_IP echobot2=$ECHO2_IP Timer C=$TIMER_C"
  fi
  if [ "$MODE" = ha ]; then
    echo "ha: dispatcher=$OUR_IP:$SIP_PORT ($(docker exec fieldlab-echobot kamailio -v 2>/dev/null | head -1 || echo '?')) vbgw1=$VBGW1_IP/$MEDIA1_IP vbgw2=$VBGW2_IP/$MEDIA2_IP 봇엔진=$LAB_BOT_URL"
  fi
  if [ "$MODE" = sbc ]; then
    echo "sbc: $(docker exec fieldlab-sbc kamailio -v 2>/dev/null | head -1 || echo '?'), $(docker exec fieldlab-sbc rtpengine --version 2>&1 | head -1 || echo '?')"
  fi
} > "$EV/run-info.txt"
cp "$ENVF" "$EV/env.sh.used"
echo "$MODE" > "$EV/lab-mode"

echo
docker exec fieldlab-asterisk asterisk -rx "pjsip show endpoints" 2>/dev/null | grep -E "Endpoint:|^ *Endpoint" | head -5 || true
cat <<MSG

랩이 올라왔다. 증빙 폴더: $EV

소프트폰 설정 (Mac 의 Linphone, Zoiper, Telephone 등)
  서버(도메인): $LAB_EXTERNAL_IP    포트 5060    전송: UDP
  사용자: 1001    비밀번호: lab1001pw
  코덱: PCMU(G.711 u-law)와 PCMA 만 켠다. 나머지(Opus, G.722, G.729)는 끈다
  DTMF: RFC 2833 (RFC 4733).  STUN, ICE: 끈다
  등록(Registered)이 되면 7000 으로 전화를 건다 (echobot 이 받는다)

시험이 끝나면 ./down.sh (캡처 정리, 로그 수집, 요약 생성)
통화 중에 우리 쪽에서 끊는 시험: docker stop fieldlab-echobot
PROXY 모드면: 7000(echobot 두 대 병렬), 7201(병렬, 한쪽 CANCEL), 7202(직렬: 486 뒤 다음), 7203(Timer C) (docs/field-test-m3.md 15장)
HA 모드면: 7100/7090 을 여러 번 건 뒤 docker kill -s TERM fieldlab-vbgw1, 다시 여러 번 (docs/field-test-m3.md 16장)
M5 모드(LAB_M5=1)면: 먼저 docker exec fieldlab-asterisk asterisk -rx "pjsip show contacts" 로 vbgw 등록을 보고, 7090·7000·7100 을 건 뒤 ./m5/flap.sh (field-test-m3.md 19장)
HIDE 모드(LAB_PROXY=1 LAB_HIDE=1)면: 7000 을 건다. 7203 을 거는 동안 7000 을 하나 더 걸면 거부된다 (19장)
FS 모드(LAB_FS=1)면: 소프트폰은 FreeSWITCH 에 1001/lab1001pw 로 등록한다. docker exec fieldlab-freeswitch fs_cli -x "sofia status profile lab reg" 로 vbgw 등록을 보고 7000, 7100, 7300, 7400 을 건다 (field-test-m3.md 20장)
SECURE 모드면: VBGW 모드와 같은 번호를 건다. Asterisk <-> VBGW 구간이 TLS 와 SRTP 다 (docs/field-test-m3.md 18장)
VBGW 모드면: 1001 에서 7090(에코 상담사) 7091(상담사가 끊음) 7092(통화 중) 7093(무응답)을 건다. 7000 은 상담사 1002 (docs/field-test-m3.md 12장)
  봇: 1001 에서 7100 을 건다(봇이 받는다). 통화 중 9=브리지 전환, 8=주의 깊은 전환, 7=REFER, #=봇이 끊음 (13장)
  우리 쪽 강제 종료 시험: docker kill fieldlab-vbgw 또는 docker kill fieldlab-media
모드: $MODE (VBGW 두 프로세스는 LAB_VBGW=1 ./up.sh, SBC 를 끼우려면 LAB_SBC=1 ./up.sh, DNS 시험은 LAB_DNS=1 ./up.sh)
DNS 모드면: 약 20초 뒤 echobot 이 1001 로 전화를 건다. 첫 대상이 죽어 있어서 그 뒤 약 32초 더 지나야 소프트폰이 울린다
MSG
