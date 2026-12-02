#!/usr/bin/env bash
# LAB_PROXY=1 시험 뒤: summary.txt(공유 가능), EVIDENCE.md(빈칸 채움), SHA256SUMS 를 만든다. down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-proxy.env; set +a
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }
set +e
python3 -I ../analyze_proxy.py --pcap "$EV/capture.pcap" --proxy-ip "$OUR_IP" --pbx-ip "$PBX_IP" \
  --echo1-ip "$ECHO1_IP" --echo2-ip "$ECHO2_IP" --sip-port "$SIP_PORT" --timer-c "${TIMER_C%s}" \
  --metrics "$EV/proxy.metrics" > "$EV/summary.txt"
rc=$?
set -e
cat "$EV/summary.txt"
if [ -f ../../../tools/sanitize_check.py ]; then
  echo; echo "== 공유 전 점검: summary.txt 에 개인정보 의심 값이 있는가 =="
  python3 -I ../../../tools/sanitize_check.py "$EV/summary.txt" || true
fi
{
  echo "# M4 S5 우리 proxy 랩 증빙 (포킹, PRX-025, FRK-012)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo "- $(grep '^proxy:' "$EV/run-info.txt" || echo 'proxy: ?')"
  echo "- 시험자: (적는다)"
  echo
  echo "## 사람이 확인하는 항목"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | 1001 -> 7000, 몇 초 듣고 1001 이 끊음 | 연결되고 톤 뒤 내 목소리 에코가 들린다(echobot 두 대 중 먼저 받은 쪽). 끊으면 정상 종료 (PRX-025, FRK-003) | | |"
  echo "| 2 | 1001 -> 7201 | 곧 연결되어 에코가 들린다. Asterisk 의 7093 은 울리다 멈춘다(CANCEL) (FRK-012) | | |"
  echo "| 3 | 1001 -> 7202 | 약 3초 뒤(7092 가 통화 중) 연결되어 에코가 들린다 (직렬 포킹) | | |"
  echo "| 4 | 1001 -> 7203, 끊지 않고 기다림 | ${TIMER_C} 남짓 울린 뒤 실패로 끝난다 (Timer C) | | |"
  echo "| 5 | (선택) 7000 통화 중 보류·해제 | 보류 뒤 에코가 다시 들린다 (re-INVITE 가 proxy 를 지남, PRX-017) | | |"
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
  echo "capture.pcap 과 *.log.jsonl 은 실제 번호를 포함할 수 있다. 프로젝트나 Claude 에 올리는 것은 summary.txt 의 내용뿐이다."
} > "$EV/EVIDENCE.md"
( cd "$EV" && for f in *; do [ "$f" = SHA256SUMS ] || [ -L "$f" ] || sha "$f"; done > SHA256SUMS )
echo
echo "생성: $EV/summary.txt, EVIDENCE.md, SHA256SUMS"
exit $rc
