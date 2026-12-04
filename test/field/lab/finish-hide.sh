#!/usr/bin/env bash
# LAB_PROXY=1 LAB_HIDE=1 시험 뒤: summary.txt 와 EVIDENCE.md (SBC-028). down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-proxy.env; set +a
set +e
python3 -I ../analyze_m5.py --mode hide --pcap "$EV/capture.pcap" --sig-ip "$OUR_IP" --pbx-ip "$PBX_IP" --echo-ips "$ECHO1_IP,$ECHO2_IP" > "$EV/summary.txt"
set -e
{ echo; echo "== proxy 지표 (끝날 때) =="; grep -E '^(sbc_|sip_proxy_topology)' "$EV/proxy.metrics" 2>/dev/null || echo "(없음)"; } >> "$EV/summary.txt"
cat "$EV/summary.txt"
{
  echo "# M5 랩 증빙 (토폴로지 은닉, SBC-028)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | 1001 -> 7000, 몇 초 뒤 끊음 | 에코가 들리고 정상 종료(BYE 가 은닉 토큰으로 돌아간다) | | |"
  echo "| 2 | 1001 -> 7203 을 걸어 둔 채 다른 소프트폰(또는 두 번째 줄)으로 7000 | 두 번째 호가 바로 실패한다(503) | | |"
  echo
  echo '```'
  cat "$EV/summary.txt"
  echo '```'
} > "$EV/EVIDENCE.md"
echo "증빙: $EV/EVIDENCE.md"
