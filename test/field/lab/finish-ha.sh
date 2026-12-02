#!/usr/bin/env bash
# LAB_HA=1 시험 뒤: summary.txt(공유 가능), EVIDENCE.md(빈칸 채움), SHA256SUMS 를 만든다. down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-ha.env; set +a
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }
set +e
python3 -I ../analyze_ha.py --pcap "$EV/capture.pcap" --disp-ip "$OUR_IP" --pbx-ip "$PBX_IP" \
  --v1-ip "$VBGW1_IP" --v2-ip "$VBGW2_IP" --sip-port "$SIP_PORT" --ping 2 --drain "${VBGW_DRAIN%s}" \
  --log1 "$EV/vbgw1.log.jsonl" --log2 "$EV/vbgw2.log.jsonl" > "$EV/summary.txt"
rc=$?
set -e
{ echo; echo "컨테이너 종료 상태:"; sed 's/^/  /' "$EV/containers.txt" 2>/dev/null || true; } >> "$EV/summary.txt"
# 미디어 프로세스 RTP 집계(끝난 호): 받은 RTP, 그중 재생하지 않은 것(다른 PT, CN), 빈 구간 무음, 보낸 RTP, 종료 안내 프레임
for n in 1 2; do
  python3 -I -c "
import json, sys
last = None
for l in open(sys.argv[1]):
    try:
        d = json.loads(l)
    except ValueError:
        continue
    if 'rx_packets' in d:
        last = d
if last:
    print('media%s RTP: 받음 %d, 재생 안 한 PT %d, CN %d, 빈 구간 무음 %d, 보냄 %d, 종료 안내 프레임 %d' % (sys.argv[2], last['rx_packets'], last['rx_bad_pt'], last['rx_cn'], last['rx_filled'], last['tx_packets'], last['farewell_frames']))
" "$EV/media$n.stats.jsonl" "$n" >> "$EV/summary.txt" 2>/dev/null || true
done
cat "$EV/summary.txt"
if [ -f ../../../tools/sanitize_check.py ]; then
  echo; echo "== 공유 전 점검: summary.txt 에 개인정보 의심 값이 있는가 =="
  python3 -I ../../../tools/sanitize_check.py "$EV/summary.txt" || true
fi
{
  echo "# M4 S5 VBGW HA 랩 증빙 (Kamailio dispatcher 뒤 두 쌍, HAA-007)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo "- $(grep '^ha:' "$EV/run-info.txt" || echo 'ha: ?')"
  echo "- 시험자: (적는다)"
  echo
  echo "## 사람이 확인하는 항목"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | 1001 -> 7100 을 4번 (각각 몇 초 듣고 끊음) | 매번 봇이 받는다. 요약에서 두 노드에 번갈아 간다 | | |"
  echo "| 2 | 1001 -> 7100 을 걸어 둔 채 다른 창에서 docker kill -s TERM fieldlab-vbgw1 | 그 호가 vbgw1 이었다면 곧 짧은 삑 뒤 봇이 끊는다(shutdown 예고). vbgw2 였다면 계속된다 (HAA-003) | | |"
  echo "| 2-1 | (docker start fieldlab-vbgw1 뒤) 1001 -> 7090(자동 상담사) 통화 중 docker kill -s TERM fieldlab-vbgw1 fieldlab-vbgw2 | 통화가 끊기지 않고 에코가 계속된다(Asterisk 가 1001 과 7090 을 직접 이음, REFER+Replaces). 1001 이 끊는다 | | |"
  echo "| 2-2 | (선택) vbgw 쪽 봇이 무시하게: 봇이 끊지 않는 경우 | ${VBGW_DRAIN_SOFT} 뒤 종료 안내를 듣고 끊긴다 (HAA-004) | | |"
  echo "| 3 | 5초 뒤 1001 -> 7100 을 4번 더 | 매번 받는다. 요약에서 모두 vbgw2 (HAA-007) | | |"
  echo "| 4 | (선택) docker start fieldlab-vbgw1, 10초 뒤 7100 을 2번 | 다시 두 노드에 간다 | | |"
  echo
  echo "## 자동 요약 (summary.txt, 주소는 역할로만 표시됨)"
  echo
  echo '```'
  cat "$EV/summary.txt"
  echo '```'
  echo
  echo "## 판정"
  echo
  echo "- 통과 / 조건부 / 실패: (적는다)"
  echo "- 발견한 결함과 조치: (적는다)"
  echo
  echo "## 파일 (이 컴퓨터에만 둔다)"
  echo
  echo "capture.pcap 과 *.log* 는 실제 번호를 포함할 수 있다. 프로젝트나 Claude 에 올리는 것은 summary.txt 의 내용뿐이다."
} > "$EV/EVIDENCE.md"
( cd "$EV" && for f in *; do [ "$f" = SHA256SUMS ] || [ -L "$f" ] || sha "$f"; done > SHA256SUMS )
echo
echo "생성: $EV/summary.txt, EVIDENCE.md, SHA256SUMS"
exit $rc
