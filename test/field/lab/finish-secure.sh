#!/usr/bin/env bash
# LAB_SECURE=1 시험 뒤: TLS·SRTP 캡처 판정과 VBGW 통계를 summary.txt 에, 사람 확인 항목을 EVIDENCE.md 에 만든다. down.sh 가 부른다.
set -eu
cd "$(dirname "$0")"
EV=$1
set -a; . ./lab-vbgw.env; set +a
sha() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }
set +e
python3 -I ../analyze_secure.py --pcap "$EV/capture.pcap" --sig-ip "$OUR_IP" --media-ip "$MEDIA_IP" --pbx-ip "$PBX_IP" \
  --sip-port "$SIP_PORT" --rtp-min "$RTP_MIN" --rtp-max "$RTP_MAX" > "$EV/summary.txt"
rc=$?
set -e
{
  echo
  echo "VBGW 마지막 통계 줄 (호 수, B 레그 결과):"
  grep '"b_attempts"' "$EV/vbgw.stats.jsonl" 2>/dev/null | tail -1 | sed 's/^/  /'
  echo "TLS 지표 (vbgw /metrics 는 내려가서 없음, 로그에서 TLS 오류 줄 수):"
  echo "  $(grep -ci 'tls' "$EV/vbgw.log.jsonl" 2>/dev/null || echo 0)"
  echo "미디어 프로세스 SRTP 거부(인증 실패·재생):"
  grep -o '"srtp_[a-z_]*":[0-9]*' "$EV/media.stats.jsonl" 2>/dev/null | sort | uniq | tail -4 | sed 's/^/  /'
  echo
  echo "컨테이너 종료 상태 (vbgw, media):"; sed 's/^/  /' "$EV/containers.txt" 2>/dev/null || true
} >> "$EV/summary.txt"
cat "$EV/summary.txt"
{
  echo "# M5 S1·S2 TLS·SRTP 랩 증빙 (TLS-026, SRT-025)"
  echo
  echo "- 시험 일시: $(sed -n 's/^시작: //p' "$EV/run-info.txt")"
  echo "- 시험한 소스: $(grep '^git:' "$EV/run-info.txt" || echo '(git 정보 없음)')"
  echo "- $(grep '^asterisk:' "$EV/run-info.txt" || echo 'asterisk: ?')"
  echo "- 시험자: (적는다)"
  echo
  echo "## 사람이 확인하는 항목"
  echo
  echo "| 번호 | 시험 | 확인 | 결과(O/X) | 메모 |"
  echo "| --- | --- | --- | --- | --- |"
  echo "| 1 | 1001 -> 7090 (자동 상담사, B 레그도 TLS·SRTP) | 연결되고 에코가 들린다. Asterisk CLI 'pjsip show channelstats' 에 SRTP 표시 (TLS-026, SRT-025) | | |"
  echo "| 2 | 1001 -> 7000, 1002 가 받음 | 서로 말소리가 들린다. 끊으면 양쪽이 끊긴다 | | |"
  echo "| 3 | 1001 -> 7100 (봇) | 봇 에코가 들린다 | | |"
  echo "| 4 | (선택) 틀린 인증서: ./certs/vbgw.pem 을 다른 CA 로 바꾼 뒤 재시작 | Asterisk 가 TLS 연결을 거부하고 호가 실패한다 (TLS-026 둘째 조건) | | |"
  echo
  echo "## 자동 판정 (summary.txt)"
  echo
  echo '```'
  cat "$EV/summary.txt"
  echo '```'
} > "$EV/EVIDENCE.md"
( cd "$EV" && sha summary.txt EVIDENCE.md capture.pcap > SHA256SUMS ) || true
echo
echo "증빙: $EV/EVIDENCE.md (사람 확인 항목을 채운다), summary.txt"
exit $rc
