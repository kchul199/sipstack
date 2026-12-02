#!/usr/bin/env bash
# LAB_VBGW=1 시험 뒤: summary.txt(공유 가능), EVIDENCE.md(빈칸 채움), SHA256SUMS 를 만든다. down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-vbgw.env; set +a
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }
set +e
python3 -I ../analyze_vbgw.py --pcap "$EV/capture.pcap" --sig-ip "$OUR_IP" --media-ip "$MEDIA_IP" --pbx-ip "$PBX_IP" \
  --sip-port "$SIP_PORT" --rtp-min "$RTP_MIN" --rtp-max "$RTP_MAX" \
  --stats "$EV/vbgw.stats.jsonl" --media-stats "$EV/media.stats.jsonl" --bot --bot-log "$EV/bot.sessions.jsonl" > "$EV/summary.txt"
rc=$?
set -e
{ echo; echo "컨테이너 종료 상태 (vbgw, media):"; sed 's/^/  /' "$EV/containers.txt" 2>/dev/null || true; } >> "$EV/summary.txt"
# 녹취(ANC-013, ANC-014): 파일 수와 길이, 채널마다 소리가 있는지만 적는다(내용은 이 컴퓨터에만)
python3 -I ../analyze_recordings.py "$EV/recordings" >> "$EV/summary.txt" || true
cat "$EV/summary.txt"
if [ -f ../../../tools/sanitize_check.py ]; then
  echo; echo "== 공유 전 점검: summary.txt 에 개인정보 의심 값이 있는가 =="
  python3 -I ../../../tools/sanitize_check.py "$EV/summary.txt" || true
fi
{
  echo "# M4 S3 VBGW 두 프로세스 랩 증빙 (B2BUA)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo "- $(grep '^vbgw:' "$EV/run-info.txt" || echo 'vbgw: ?')"
  echo "- 시험자: (적는다)"
  echo
  echo "## 사람이 확인하는 항목"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | 1001 -> 7000, 1002 가 받음, 1001 이 끊음 | 1002 가 울리고, 받으면 1001 에 연결음이 끝나고 서로 말소리가 들린다. 1001 이 끊으면 1002 도 끊긴다 (B2B-020, ANC-014) | | |"
  echo "| 2 | 1001 -> 7000, 1002 가 받음, 1002 가 끊음 | 1002 가 끊으면 1001 도 끊긴다 (B2B-020) | | |"
  echo "| 3 | 1002 가 거절(Decline/Busy) | 1001 에 통화 중 또는 실패 안내가 나온다 (B2B-007) | | |"
  echo "| 4 | 1002 가 울리는 중에 1001 이 끊음 | 1002 의 벨이 멈춘다 (B2B-008) | | |"
  echo "| 5 | 통화 중 DTMF | 1001 에서 누른 숫자가 1002 에 들린다(소프트폰이 RFC 4733 을 소리로 내면) (ANC-005, ANC-014) | | |"
  echo "| 7 | 1001 -> 7100 (봇) | 연결음 뒤 받고, 삑 소리 0.5초 다음 내 목소리 에코가 봇을 거쳐 들린다 (VBG-027, D-28) | | |"
  echo "| 8 | 7100 에서 9 (브리지 전환) | 자동 상담사 7090 에 이어지고 계속 에코가 들린다(이번엔 상담사 에코) (VBG-006) | | |"
  echo "| 9 | 7100 에서 8 (주의 깊은 전환) | 잠시 뒤 상담사 7090 으로 넘어간다. Asterisk 가 두 호를 잇는다 (RFR-016, RFR-022) | | |"
  echo "| 10 | 7100 에서 7 (REFER 전환), #(봇이 끊음) | 7: 7090 으로 넘어감. #: 봇이 끊는다 (VBG-007) | | |"
  echo "| 11 | 증빙 폴더의 recordings/*.wav 를 들어 본다 | 709X(또는 7000) 브리지 호마다 파일 하나, 왼쪽 채널 고객(1001), 오른쪽 상담사. 두 목소리가 시간이 맞게 들린다 (ANC-013, ANC-014) | | |"
  echo "| 6 | (선택) 통화 중 docker kill fieldlab-media | 두 소프트폰의 통화가 30초 안에 끊기거나 소리가 끊긴다. 결과를 그대로 적는다 (MCT-009, MCT-015) | | |"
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
  echo "capture.pcap 은 통화 음성과 실제 전화번호를 포함한다. vbgw.log.jsonl 도 실제 값을 포함할 수 있다."
  echo "프로젝트나 Claude 에 올리는 것은 summary.txt 의 내용(또는 이 문서의 자동 요약)뿐이다."
} > "$EV/EVIDENCE.md"
( cd "$EV" && for f in *; do [ "$f" = SHA256SUMS ] || [ -L "$f" ] || sha "$f"; done > SHA256SUMS )
echo
echo "생성: $EV/summary.txt, EVIDENCE.md, SHA256SUMS"
exit $rc
