#!/usr/bin/env bash
# echobot 로그를 한 줄씩 요약해서 실시간으로 본다 (SIP 메시지는 첫 줄만).
cd "$(dirname "$0")"
[ -e evidence/latest/echobot.log.jsonl ] || { echo "먼저 ./run.sh 를 실행한다"; exit 1; }
tail -n +1 -F evidence/latest/echobot.log.jsonl 2>/dev/null | python3 -I -u -c '
import sys, json
for ln in sys.stdin:
    try: j = json.loads(ln)
    except ValueError:
        print(ln.rstrip()); continue
    msg = (j.get("msg") or "").split("\r\n")[0][:90]
    extra = " ".join("%s=%s" % (k, j[k]) for k in ("dir", "method", "from", "to", "state") if k in j)
    print("%s %-5s %-11s %s %s" % (j.get("time", "")[11:23], j.get("level", ""), j.get("module", ""), msg, extra))
'
