#!/usr/bin/env bash
# Mac: 종료 안내 음성(한국어, 음성 Yuna)을 vbgw-media -farewell 용 WAV(PCM 16비트, 모노, 8000 Hz)로 만든다.
#   tools/make-farewell.sh                       # 기본 문구 -> test/field/lab/assets/farewell-ko.wav
#   tools/make-farewell.sh "문구" out.wav
# 음성이 없다는 오류면: 시스템 설정 > 손쉬운 사용 > 읽어 주기 > 시스템 음성 > 음성 관리에서 한국어(Yuna)를 받는다.
set -eu
cd "$(dirname "$0")/.."
TEXT=${1:-"고객님, 시스템 점검으로 통화가 곧 종료됩니다. 잠시 후 다시 걸어 주시기 바랍니다. 감사합니다."}
OUT=${2:-test/field/lab/assets/farewell-ko.wav}
command -v say >/dev/null && command -v afconvert >/dev/null || { echo "macOS 의 say, afconvert 가 필요하다"; exit 1; }
TMP=$(mktemp -t farewell).aiff
say -v Yuna -r 175 -o "$TMP" "$TEXT"
mkdir -p "$(dirname "$OUT")"
afconvert -f WAVE -d LEI16@8000 -c 1 "$TMP" "$OUT"
rm -f "$TMP"
echo "만듦: $OUT ($(wc -c < "$OUT" | tr -d ' ') 바이트). 15초를 넘으면 vbgw-media 가 거부한다"
