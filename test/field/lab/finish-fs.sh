#!/usr/bin/env bash
# LAB_FS=1 시험 뒤: summary.txt 와 EVIDENCE.md 를 만든다 (IOP-001~003, CMP-009). down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-vbgw.env; set +a
set +e
python3 -I ../analyze_fs.py --pcap "$EV/capture.pcap" --sig-ip "$OUR_IP" --media-ip "$MEDIA_IP" --pbx-ip "$PBX_IP" --rtp-min "$RTP_MIN" --rtp-max "$RTP_MAX" > "$EV/summary.txt"
set -e
{ echo; echo "== vbgw 등록 지표 (끝날 때) =="; grep -E '^vbgw_regist' "$EV/vbgw.metrics" 2>/dev/null || echo "(없음)"
  echo; echo "== FreeSWITCH 등록 목록 =="; grep -iE 'vbgw|Total' "$EV/freeswitch-reg.txt" 2>/dev/null | sed -E 's/[0-9]{3,}/N/g' || echo "(없음)"; } >> "$EV/summary.txt"
cat "$EV/summary.txt"
{
  echo "# M6 S2 랩 증빙 (FreeSWITCH 상호 운용: IOP-001~003, CMP-009)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo "- FreeSWITCH: $(sed -n 's/^freeswitch: //p' "$EV/run-info.txt")"
  echo "- 시험자: (적는다)"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | sofia status profile lab reg | vbgw 가 등록되어 있다 | | |"
  echo "| 2 | 1001 -> 7000 | 1002 가 받고 서로 들린다(B2BUA 브리지) | | |"
  echo "| 3 | 1001 -> 7100 | 봇 삐 소리와 에코 | | |"
  echo "| 4 | 1001 -> 7300 | 등록된 Contact 로 vbgw 에 와서 1002 가 받는다(요약의 7300 200) | | |"
  echo "| 5 | 1001 -> 7400 | TLS·SRTP 로 봇에 닿는다(요약의 TLS, SRTP 흐름). 1001 이 끊으면 BYE 가 TLS 로 간다 | | |"
  echo "| 6 | 봇 호에서 9 | 7090(FreeSWITCH 에코)로 브리지 전환 | | |"
  echo
  echo '```'
  cat "$EV/summary.txt"
  echo '```'
} > "$EV/EVIDENCE.md"
