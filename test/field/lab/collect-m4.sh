#!/usr/bin/env bash
# M4 종합 시험(field-test-m3.md 17장) 뒤: 증빙 폴더들의 summary.txt 만 한 파일로 모은다(공유 가능, 번호 없음).
#   ./collect-m4.sh 20261203-1012 20261203-1030 ...   (폴더 이름, 없으면 오늘 폴더 전부)
set -eu
cd "$(dirname "$0")/../evidence"
OUT=m4-summary-$(date +%Y%m%d-%H%M).txt
DIRS=("$@")
[ ${#DIRS[@]} -gt 0 ] || DIRS=($(ls -d "$(date +%Y%m%d)"-* 2>/dev/null || true))
{
  echo "# M4 종합 시험 요약 묶음 ($(date '+%Y-%m-%d %H:%M'))"
  for d in "${DIRS[@]}"; do
    echo; echo "================ $d ($(cat "$d/lab-mode" 2>/dev/null || echo direct))"
    if [ -f "$d/summary.txt" ]; then cat "$d/summary.txt"; else echo "(summary.txt 없음: ./down.sh 를 돌리지 않았다)"; fi
  done
} > "$OUT"
grep -c '\[FAIL\]' "$OUT" >/dev/null && echo "FAIL $(grep -c '\[FAIL\]' "$OUT")개" || true
if [ -f ../../../tools/sanitize_check.py ]; then python3 -I ../../../tools/sanitize_check.py "$OUT" || true; fi
echo "만듦: test/field/evidence/$OUT (이 파일만 공유)"
