#!/usr/bin/env bash
# LAB_M5=1 시험 뒤: summary.txt 와 EVIDENCE.md 를 만든다 (CMP-008, OUT-009). down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-vbgw.env; set +a
set +e
python3 -I ../analyze_m5.py --mode m5 --pcap "$EV/capture.pcap" --sig-ip "$OUR_IP" --pbx-ip "$PBX_IP" > "$EV/summary.txt"
set -e
{ echo; echo "== vbgw 등록 지표 (끝날 때) =="; grep -E '^vbgw_regist' "$EV/vbgw.metrics" 2>/dev/null || echo "(없음)"; } >> "$EV/summary.txt"
cat "$EV/summary.txt"
{
  echo "# M5 S5 랩 증빙 (등록·Outbound, 트렁크 프로파일: OUT-009, CMP-008)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo "- 시험자: (적는다)"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | pjsip show contacts | echobot aor 에 vbgw Contact 가 있다(Avail 또는 NonQual) | | |"
  echo "| 2 | 1001 -> 7090 | 에코가 들린다. 호는 등록된 Contact 로 왔다(요약) | | |"
  echo "| 3 | 1001 -> 7000 | 1002 가 받고 서로 들린다. B 레그에 asterisk 프로파일(요약) | | |"
  echo "| 4 | 1001 -> 7100 | 봇 에코 | | |"
  echo "| 5 | ./m5/flap.sh 뒤 1001 -> 7090 | flap.sh 가 '다시 등록됨', 호가 다시 된다 | | |"
  echo
  echo '```'
  cat "$EV/summary.txt"
  echo '```'
} > "$EV/EVIDENCE.md"
echo "증빙: $EV/EVIDENCE.md (빈칸을 채워 summary.txt 와 함께 공유)"
