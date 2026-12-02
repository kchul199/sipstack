#!/usr/bin/env bash
# 사용: ./collect.sh snap <이름>   시험 중 지표(/metrics)를 저장
#       ./collect.sh finish        시험 뒤 요약(summary.txt)과 증빙 양식(EVIDENCE.md), 해시 목록 생성
set -eu
cd "$(dirname "$0")"
. "${FIELD_ENV:-./env.sh}"
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }
[ -e evidence/latest ] || { echo "증빙 폴더가 없다"; exit 1; }
EV=$(cd evidence/latest && pwd -P)

case "${1:-}" in
snap)
  label=${2:-snap}
  f="$EV/metrics-$label-$(date +%H%M%S).txt"
  curl -fsS http://127.0.0.1:9090/metrics > "$f" && echo "저장: $f"
  ;;
finish)
  [ -f "$EV/capture.pcap" ] || { echo "capture.pcap 이 없다. ./capture.sh 를 실행했는지 확인"; exit 1; }
  ARGS=(--pcap "$EV/capture.pcap" --our-ip "$OUR_IP" --pbx-ip "$PBX_IP" --sip-port "$SIP_PORT"
        --rtp-min "$RTP_MIN" --rtp-max "$RTP_MAX" --tone "${TONE_FRAMES:-50}")
  [ -n "${PBX_MEDIA_IP:-}" ] && ARGS+=(--pbx-media-ip "$PBX_MEDIA_IP")
  [ -f "$EV/echobot.log.jsonl" ] && ARGS+=(--log "$EV/echobot.log.jsonl")
  [ -f "$EV/echobot.stats.jsonl" ] && ARGS+=(--stats "$EV/echobot.stats.jsonl")
  set +e
  python3 -I ./analyze_evidence.py "${ARGS[@]}" > "$EV/summary.txt"
  rc=$?
  set -e
  cat "$EV/summary.txt"
  if [ -f ../../tools/sanitize_check.py ]; then
    echo; echo "== 공유 전 점검: summary.txt 에 개인정보 의심 값이 있는가 =="
    python3 -I ../../tools/sanitize_check.py "$EV/summary.txt" || true
  fi
  {
    echo "# M3 실장비 시험 증빙"
    echo
    echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
    echo "- 장비 종류/모델/버전: (적는다)"
    echo "- 장비의 트렁크 설정 요약(코덱, DTMF 방식, Session Timer, 100rel): (적는다)"
    echo "- 시험자: (적는다)"
    echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
    echo "- echobot sha256: $(sed -n 's/^echobot sha256: //p' "$EV/run-info.txt")"
    echo
    echo "## 사람이 확인하는 항목 (요구사항 10.4)"
    echo
    echo "| 번호 | 확인 | 결과(O/X) | 메모 |"
    echo "| --- | --- | --- | --- |"
    echo "| 1 | 상대 ptime 과 협상 코덱이 SDP 요약과 같고, 말하면 에코가 들린다 (REL-004, REL-008) | | |"
    echo "| 2 | 시작 직후 톤 1초가 들리고, 누른 DTMF 가 되돌아온다 (DTM-003, DTM-005) | | |"
    echo "| 3 | hold 하면 소리가 멈추고 재개하면 돌아온다 (OAN-009) | | |"
    echo "| 4 | 장비 RTP 가 SDP 와 다른 주소에서 오지 않는다 (REL-007) — 위 자동 판정 참조 | | |"
    echo "| 5 | Session Timer: 협상 간격의 절반 이후 갱신 요청이 오가고 통화가 끊기지 않는다 (SST) | | |"
    echo "| 6 | 장비 쪽에서 끊었을 때와 우리 쪽에서 끊었을 때(Ctrl-C) 모두 BYE/200 으로 정리된다 | | |"
    echo "| 7 | 통화 중·후 echobot 비정상 종료나 반복 오류 로그가 없다 | | |"
    echo
    echo "TCP-007, 014, 015, LIM-002, LIM-003 (L 시험) 은 UDP 트렁크 1건 시험과 별도다. 하지 않았으면 \"미실시\" 로 적는다."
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
    echo "capture.pcap 은 통화 음성과 실제 전화번호를 포함한다. 로그의 call_id 와 주소 필드도 실제 값을 포함할 수 있다."
    echo "프로젝트나 Claude 에 올리는 것은 summary.txt 의 내용(또는 이 문서의 자동 요약)뿐이다."
  } > "$EV/EVIDENCE.md"
  ( cd "$EV" && for f in *; do [ "$f" = SHA256SUMS ] || [ -L "$f" ] || sha "$f"; done > SHA256SUMS )
  echo
  echo "생성: $EV/summary.txt, EVIDENCE.md, SHA256SUMS"
  echo "EVIDENCE.md 의 빈칸(장비 정보, 사람 확인 결과, 판정)을 채운다."
  exit $rc
  ;;
*)
  echo "사용: $0 snap <이름> | finish"; exit 2 ;;
esac
