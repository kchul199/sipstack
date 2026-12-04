#!/usr/bin/env bash
# 캡처를 닫고 로그를 모은 뒤 랩을 내리고, 요약과 증빙 양식을 만든다.
set -eu
cd "$(dirname "$0")"
FIELD=$(cd .. && pwd)
[ -e "$FIELD/evidence/latest" ] || { echo "증빙 폴더가 없다. up.sh 를 먼저 실행"; exit 1; }
EV=$(cd "$FIELD/evidence/latest" && pwd -P)
MODE=$(cat "$EV/lab-mode" 2>/dev/null || echo direct)
if [ "$MODE" = fs ]; then
  ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml -f docker-compose.fs.yml)
elif [ "$MODE" = m5 ]; then
  ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml -f docker-compose.m5.yml)
elif [ "$MODE" = hide ]; then
  ENVF=lab-proxy.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.proxy.yml -f docker-compose.hide.yml)
elif [ "$MODE" = secure ]; then
  ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml -f docker-compose.secure.yml)
  export LAB_SECURE_AGENT=x # compose needs the variable to parse; the containers are already up
elif [ "$MODE" = vbgw ]; then
  ENVF=lab-vbgw.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.vbgw.yml)
elif [ "$MODE" = proxy ]; then
  ENVF=lab-proxy.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.proxy.yml)
elif [ "$MODE" = ha ]; then
  ENVF=lab-ha.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.ha.yml)
elif [ "$MODE" = dns ]; then
  ENVF=lab.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.dns.yml)
elif [ "$MODE" = sbc ]; then
  ENVF=lab-sbc.env; COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.sbc.yml)
else
  ENVF=lab.env; COMPOSE=(docker compose)
fi
set -a; . "./$ENVF"; set +a
export EVIDENCE_DIR="$EV"

"${COMPOSE[@]}" stop sniffer >/dev/null 2>&1 || true
# docker logs 는 컨테이너의 stdout 은 stdout 으로, stderr 는 stderr 로 내보낸다 (echobot 은 로그를 stderr, 통계를 stdout 에 쓴다)
if [ "$MODE" = m5 ]; then
  docker exec fieldlab-media wget -qO- "http://$OUR_IP:9100/metrics" >"$EV/vbgw.metrics" 2>/dev/null || true
  docker exec fieldlab-asterisk asterisk -rx "pjsip show contacts" >"$EV/asterisk-contacts.txt" 2>&1 || true
fi
if [ "$MODE" = fs ]; then
  docker exec fieldlab-media wget -qO- "http://$OUR_IP:9100/metrics" >"$EV/vbgw.metrics" 2>/dev/null || true
  docker exec fieldlab-freeswitch fs_cli -x "sofia status profile lab reg" >"$EV/freeswitch-reg.txt" 2>&1 || true
  docker logs fieldlab-freeswitch >"$EV/freeswitch.log" 2>&1 || true
fi
if [ "$MODE" = vbgw ] || [ "$MODE" = secure ] || [ "$MODE" = m5 ] || [ "$MODE" = fs ]; then
  sleep 3 # one more stats line (every 2 s) after the last call, so "calls left" is not read from before its end
  docker logs fieldlab-vbgw >"$EV/vbgw.stats.jsonl" 2>"$EV/vbgw.log.jsonl" || true
  docker logs fieldlab-media >"$EV/media.stats.jsonl" 2>"$EV/media.log" || true
  docker logs fieldlab-botengine >"$EV/bot.sessions.jsonl" 2>"$EV/bot.log" || true
  docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' fieldlab-vbgw fieldlab-media >"$EV/containers.txt" 2>&1 || true
elif [ "$MODE" = proxy ] || [ "$MODE" = hide ]; then
  docker logs fieldlab-echobot >"$EV/proxy.stdout" 2>"$EV/proxy.log.jsonl" || true
  docker exec fieldlab-echobot wget -qO- "http://$OUR_IP:9100/metrics" >"$EV/proxy.metrics" 2>/dev/null || true
  docker logs fieldlab-echobot1 >"$EV/echobot1.stats.jsonl" 2>"$EV/echobot1.log.jsonl" || true
  docker logs fieldlab-echobot2 >"$EV/echobot2.stats.jsonl" 2>"$EV/echobot2.log.jsonl" || true
elif [ "$MODE" = ha ]; then
  sleep 3
  docker logs fieldlab-echobot >"$EV/dispatcher.log" 2>&1 || true
  for n in 1 2; do
    docker logs fieldlab-vbgw$n >"$EV/vbgw$n.stats.jsonl" 2>"$EV/vbgw$n.log.jsonl" || true
    docker logs fieldlab-media$n >"$EV/media$n.stats.jsonl" 2>"$EV/media$n.log" || true
  done
  docker logs fieldlab-botengine >"$EV/bot.sessions.jsonl" 2>"$EV/bot.log" || true
  docker inspect -f '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}}' fieldlab-vbgw1 fieldlab-vbgw2 fieldlab-media1 fieldlab-media2 >"$EV/containers.txt" 2>&1 || true
else
  docker logs fieldlab-echobot >"$EV/echobot.stats.jsonl" 2>"$EV/echobot.log.jsonl" || true
fi
docker logs fieldlab-asterisk >"$EV/asterisk.log" 2>&1 || true
if [ "$MODE" = sbc ]; then docker logs fieldlab-sbc >"$EV/sbc.log" 2>&1 || true; fi
if [ "$MODE" = dns ]; then docker logs fieldlab-dns >"$EV/dns.log" 2>&1 || true; fi
echo "종료 시각: $(date '+%Y-%m-%d %H:%M:%S %z')" >> "$EV/run-info.txt"
"${COMPOSE[@]}" down >/dev/null 2>&1 || true

if [ ! -s "$EV/capture.pcap" ]; then
  echo "capture.pcap 이 비었다. 통화를 하지 않았거나 sniffer 가 실패했다. (docker compose logs sniffer 는 이미 내려갔다)"; exit 1
fi
if [ "$MODE" = secure ]; then
  exec ./finish-secure.sh "$EV"
fi
if [ "$MODE" = vbgw ]; then
  exec ./finish-vbgw.sh "$EV"
fi
if [ "$MODE" = m5 ]; then
  exec ./finish-m5.sh "$EV"
fi
if [ "$MODE" = fs ]; then
  exec ./finish-fs.sh "$EV"
fi
if [ "$MODE" = hide ]; then
  exec ./finish-hide.sh "$EV"
fi
if [ "$MODE" = proxy ]; then
  exec ./finish-proxy.sh "$EV"
fi
if [ "$MODE" = ha ]; then
  exec ./finish-ha.sh "$EV"
fi
FIELD_ENV="$PWD/$ENVF" "$FIELD/collect.sh" finish
