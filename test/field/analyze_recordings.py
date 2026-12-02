#!/usr/bin/env python3
"""녹취 파일 요약 (ANC-013, ANC-014): 파일 수, 길이, 형식, 채널마다 소리가 있는 시간만 적는다.
녹취 내용(음성)은 이 컴퓨터에만 둔다. 사용: python3 -I analyze_recordings.py <폴더>"""
import os
import struct
import sys
import wave


def main():
    d = sys.argv[1]
    fs = sorted(f for f in os.listdir(d) if f.endswith(".wav")) if os.path.isdir(d) else []
    print()
    print("녹취 파일 %d개 (상담사와 브리지된 호마다 하나, 채널 1 고객, 채널 2 상담사)" % len(fs))
    for i, f in enumerate(fs, 1):
        with wave.open(os.path.join(d, f)) as w:
            n, ch, rate = w.getnframes(), w.getnchannels(), w.getframerate()
            b = w.readframes(n)
        loud = [0, 0]
        if ch == 2:
            for j in range(0, len(b) - 3, 4):
                for c in (0, 1):
                    if abs(struct.unpack_from("<h", b, j + 2 * c)[0]) > 500:
                        loud[c] += 1
        ok = ch == 2 and rate == 8000 and loud[0] > 4000 and loud[1] > 4000
        print("  [%s] 녹취 %d: %.1f초, %d채널 %d Hz, 소리 있는 시간 고객 %.1f초, 상담사 %.1f초" % (
            "PASS" if ok else "CHECK", i, n / max(rate, 1), ch, rate, loud[0] / 8000, loud[1] / 8000))


if __name__ == "__main__":
    main()
