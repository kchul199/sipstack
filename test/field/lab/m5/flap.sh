#!/usr/bin/env bash
# LAB_M5=1 랩에서 vbgw 를 망에서 잠깐 뗀다 (OUT-009): 등록 갱신이 실패하고, 다시 붙이면 다시 등록해야 한다.
#   ./m5/flap.sh [초]   (기본 90초: Expires 60 의 갱신 시점과 첫 재시도 대기를 넘긴다)
set -eu
SECS=${1:-90}
NET=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' fieldlab-vbgw)
m() { docker exec fieldlab-media wget -qO- http://172.29.77.20:9100/metrics 2>/dev/null | grep -E '^vbgw_registered|^vbgw_registration_failures_total' || echo "(metrics 없음)"; }
echo "== 떼기 전"; m
docker network disconnect "$NET" fieldlab-vbgw
echo "$(date +%T) vbgw 를 $NET 에서 뗐다. ${SECS}초 기다린다"
sleep "$SECS"
docker network connect --ip 172.29.77.20 "$NET" fieldlab-vbgw
echo "$(date +%T) 다시 붙였다. 재등록을 기다린다(최대 2분)"
for i in $(seq 1 60); do
  if m | grep -q '^vbgw_registered{trunk="pbx"} 1'; then echo "$(date +%T) 다시 등록됨"; m; exit 0; fi
  sleep 2
done
echo "2분 안에 다시 등록되지 않았다"; m; exit 1
