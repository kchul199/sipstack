#!/usr/bin/env bash
# G.711 exhaustive comparison against ffmpeg (COD-001..005 external reference).
set -eu
cd "$(dirname "$0")/../.."
D=$(mktemp -d)
go run ./test/g711ref "$D"
for law in mulaw alaw; do
  ffmpeg -v error -f "$law" -ar 8000 -ac 1 -i "$D/codes.raw" -f s16le -c:a pcm_s16le "$D/ref-dec-$law.raw"
  ffmpeg -v error -f s16le -ar 8000 -ac 1 -i "$D/lin.raw" -f "$law" -c:a "pcm_$law" "$D/ref-enc-$law.raw"
done
python3 - "$D" <<'PY'
# Decoding must match ffmpeg exactly (the reconstruction levels are fixed by
# G.711). Encoding is checked against the G.191 reference in Go
# (TestG711MatchesG191Exhaustive); ffmpeg rounds to the nearest level from its
# own table, so its encoder is only reported here, not required to match.
import sys, struct
d = sys.argv[1]
bad = 0
for law in ("mulaw", "alaw"):
    for kind, n, unit in (("dec", 256, 2), ("enc", 65536, 1)):
        a = open(f"{d}/ours-{kind}-{law}.raw", "rb").read()
        b = open(f"{d}/ref-{kind}-{law}.raw", "rb").read()
        if len(a) != len(b):
            print(f"{law} {kind}: length {len(a)} vs {len(b)}"); bad += 1; continue
        diff = [i for i in range(n) if a[i*unit:(i+1)*unit] != b[i*unit:(i+1)*unit]]
        print(f"{law} {kind} vs ffmpeg: {n - len(diff)}/{n} identical" + ("" if kind == "dec" else " (informative)"))
        if kind == "dec":
            bad += len(diff)
sys.exit(1 if bad else 0)
PY
rm -rf "$D"
go test ./media -run TestG711MatchesG191Exhaustive -count=1
