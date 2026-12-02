#!/usr/bin/env python3
"""VBGW HA 랩(LAB_HA=1) 증빙 분석기 (표준 라이브러리만 사용, M4 S5-06, HAA-007).

캡처는 dispatcher 의 네트워크에서 뜬다: 장비(PBX) <-> dispatcher(DISP) <-> 두 vbgw(V1, V2).
OPTIONS 감시의 응답(200/503/없음)으로 노드별 상태 변화를 시간순으로 세우고, 새 호가 어느 노드로 갔는지,
드레인이 시작된 뒤 새 호가 다른 노드로 갔는지, 드레인 중 노드의 진행 중 호가 어떻게 끝났는지를 본다.
출력에는 전화번호, 이름, Call-ID, IP 주소, 헤더 값을 넣지 않는다. 주소는 역할로만 적는다.

사용:
  python3 -I analyze_ha.py --pcap capture.pcap --disp-ip A --pbx-ip B --v1-ip C --v2-ip D [--sip-port 5090]
      [--ping 2] [--drain 15] [--log1 vbgw1.log.jsonl] [--log2 vbgw2.log.jsonl]
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_evidence import ip_of, parse_sip, read_packets, udp_of  # noqa: E402


def branch_of(m):
    v = (m["hdr"].get("via") or [""])[0].split(",")[0]
    for p in v.split(";")[1:]:
        k, _, val = p.strip().partition("=")
        if k.lower() == "branch":
            return val
    return ""


def has_tag(h):
    return any(p.strip().lower().startswith("tag=") for p in h.split(";")[1:])


class Call:
    def __init__(self, t):
        self.t = t
        self.tries = []      # [t, node, final code or None]
        self.up = None       # final to PBX
        self.end = None      # (t, who sent BYE first: PBX or node)
        self.refer = None    # (t, node) our REFER (drain: agent call handed to the PBX)
        self.notify = []     # sipfrag codes the PBX reported
        self.reason = None   # Reason header of the node's BYE


def analyze(a):
    roles = {a.disp_ip: "DISP", a.pbx_ip: "PBX", a.v1_ip: "V1", a.v2_ip: "V2"}
    pings = {"V1": [], "V2": []}   # (t, code or None)
    sent_ping = {}                 # branch -> (t, node)
    calls, order = {}, []
    t_first = None
    for t, lt, pkt in read_packets(a.pcap):
        u = udp_of(ip_of(lt, pkt))
        if not u or u["frag"]:
            continue
        m = parse_sip(u["payload"])
        if not m:
            continue
        t_first = t if t_first is None else t_first
        src, dst = roles.get(u["src"], "OTHER"), roles.get(u["dst"], "OTHER")
        line = m["line"]
        req = not line.startswith("SIP/2.0")
        cseq = (m["hdr"].get("cseq") or ["0 X"])[0].split()
        meth = cseq[-1]
        if meth == "OPTIONS":
            if req and src == "DISP" and dst in pings:
                sent_ping[branch_of(m)] = (t, dst)
            elif not req and dst == "DISP" and src in pings:
                b = branch_of(m)
                if b in sent_ping:
                    t0, node = sent_ping.pop(b)
                    pings[node].append((t0, int(line.split()[1])))
            continue
        cid = (m["hdr"].get("call-id") or [""])[0]
        to = (m["hdr"].get("to") or [""])[0]
        c = calls.get(cid)
        if req and line.startswith("INVITE ") and src == "PBX" and not has_tag(to) and c is None:
            c = Call(t)
            calls[cid] = c
            order.append(c)
            continue
        if c is None:
            continue
        if req:
            method = line.split()[0]
            if method == "INVITE" and src == "DISP" and dst in ("V1", "V2") and not has_tag(to):
                if not c.tries or c.tries[-1][1] != dst or c.tries[-1][2] is not None:
                    c.tries.append([t, dst, None])
            elif method == "BYE" and c.end is None and src != "DISP":  # the first hop names who hung up
                c.end = (t, src)
                if src in ("V1", "V2") and m["hdr"].get("reason"):
                    c.reason = "cause=503" in m["hdr"]["reason"][0]
            elif method == "REFER" and src in ("V1", "V2") and c.refer is None:
                c.refer = (t, src)
            elif method == "NOTIFY" and src == "PBX":
                b = m["body"].strip().split(" ")
                if len(b) >= 2 and b[0] == "SIP/2.0" and b[1].isdigit():
                    c.notify.append(int(b[1]))
        else:
            code = int(line.split()[1])
            if meth != "INVITE" or code < 200:
                continue
            if src in ("V1", "V2") and dst == "DISP" and c.tries:
                for tr in reversed(c.tries):
                    if tr[1] == src and tr[2] is None:
                        tr[2] = code
                        break
            elif src == "DISP" and dst == "PBX" and c.up is None:
                c.up = code
    # pings for unanswered: OPTIONS sent with no reply
    for b, (t0, node) in sent_ping.items():
        pings[node].append((t0, None))
    for n in pings:
        pings[n].sort()
    return pings, order, t_first or 0


def changes(series):
    out, last = [], "start"
    for t, code in series:
        st = "up" if code and 200 <= code < 300 else ("503" if code == 503 else ("none" if code is None else str(code)))
        if st != last:
            out.append((t, st))
            last = st
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--disp-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--v1-ip", required=True)
    ap.add_argument("--v2-ip", required=True)
    ap.add_argument("--sip-port", type=int, default=5090)
    ap.add_argument("--ping", type=float, default=2.0, help="dispatcher OPTIONS interval (s)")
    ap.add_argument("--drain", type=float, default=15.0, help="vbgw -drain (s)")
    ap.add_argument("--log1")
    ap.add_argument("--log2")
    a = ap.parse_args()
    pings, calls, t0 = analyze(a)
    fails, checks = 0, 0

    def check(ok, what):
        nonlocal fails, checks
        checks += 1
        if not ok:
            fails += 1
        print("    [%s] %s" % ("PASS" if ok else "FAIL", what))

    print("== VBGW HA 랩 요약 (LAB_HA=1) ==")
    ch = {}
    for n in ("V1", "V2"):
        ch[n] = changes(pings[n])
        print("%s 감시 OPTIONS %d번, 상태 변화: %s" % (n, len(pings[n]), ", ".join("+%.1fs %s" % (t - t0, s) for t, s in ch[n]) or "-"))
    print("새 호 %d건" % len(calls))
    for i, c in enumerate(calls, 1):
        tries = " -> ".join("%s %s" % (tr[1], tr[2] if tr[2] else "-") for tr in c.tries) or "-"
        end = ("끝 +%.1fs %s 가 BYE%s" % (c.end[0] - t0, c.end[1], " (Reason 503)" if c.reason else "")) if c.end else "BYE 없음"
        if c.refer:
            end += " | +%.1fs %s REFER(넘김) -> NOTIFY %s" % (c.refer[0] - t0, c.refer[1], " ".join(map(str, c.notify)) or "-")
        print("  호 %d: +%.1fs | %s | 장비에 %s | %s" % (i, c.t - t0, tries, c.up or "-", end))
    print()
    print("판정")
    answered = [c for c in calls if c.up == 200]
    by = {"V1": 0, "V2": 0}
    for c in answered:
        ok_tr = [tr for tr in c.tries if tr[2] == 200]
        if ok_tr:
            by[ok_tr[-1][1]] += 1
    print("  받은 호의 노드: V1 %d, V2 %d" % (by["V1"], by["V2"]))
    drained = [n for n in ("V1", "V2") if any(s in ("503", "none") for _, s in ch[n])]
    if not drained:
        check(by["V1"] > 0 and by["V2"] > 0, "두 노드 모두 호를 받음 (round robin)")
        print("  드레인 시험이 없다 (docker kill -s TERM fieldlab-vbgw1 을 하지 않았거나 캡처 전)")
    for n in drained:
        other = "V2" if n == "V1" else "V1"
        t_d = next(t for t, s in ch[n] if s in ("503", "none"))
        print("  %s 드레인 시작(첫 503/무응답 감시): +%.1fs" % (n, t_d - t0))
        grace = 2 * a.ping + 1.0
        after = [c for c in calls if c.t > t_d + grace and not any(t > t_d and s == "up" for t, s in ch[n] if t < c.t)]
        to_n = [c for c in after if any(tr[1] == n for tr in c.tries)]
        ok_other = [c for c in after if c.up == 200 and c.tries and c.tries[-1][1] == other]
        if not after:
            print("    드레인 뒤 새 호 없음: 넘김 비율은 이번 실행에서 보지 않는다")
        else:
            check(not to_n, "그 호는 %s 로 하나도 가지 않음 (HAA-007): %d건 갔음" % (n, len(to_n)))
            check(len(ok_other) == len(after), "그 호의 100%%가 %s 에서 받음: %d/%d" % (other, len(ok_other), len(after)))
        window = [c for c in calls if t_d - a.ping <= c.t <= t_d + grace]
        retried = [c for c in window if len(c.tries) > 1]
        lost = [c for c in window if c.up != 200 and any(tr[1] == n and tr[2] == 503 for tr in c.tries)]
        if window:
            print("  감시가 알기 전 사이의 새 호 %d건: 다른 노드로 다시 보냄 %d, 잃음 %d" % (len(window), len(retried), len(lost)))
            check(not lost, "그 사이 %s 의 503 을 받은 호도 다른 노드로 넘어감" % n)
        inprog = [c for c in calls if c.t < t_d and c.up == 200 and c.tries and c.tries[-1][1] == n and (c.end is None or c.end[0] > t_d)]
        for c in inprog:
            if c.end and c.end[1] == n:
                d = c.end[0] - t_d
                check(abs(d - a.drain) < a.ping + 2.5 or d < a.drain, "드레인 중 진행 호가 %s 의 BYE 로 끝남: 드레인 시작 +%.1fs (상한 %.0f초, HAA-004)" % (n, d, a.drain))
            elif c.end:
                print("    진행 호 하나는 드레인 시간 안에 %s 가 끊음 (HAA-003: 진행 호는 이어짐)" % c.end[1])
        # the node may exit before the next probe: count REFERs from a little before the probe saw it
        handed = [c for c in calls if c.refer and c.refer[1] == n and c.refer[0] >= t_d - 2 * a.ping - 2]
        for c in handed:
            check(200 in c.notify, "드레인 중 상담사 호를 장비에 넘김: REFER+Replaces, NOTIFY %s (D-36)" % (" ".join(map(str, c.notify)) or "-"))
        back = [t for t, s in ch[n] if s == "up" and t > t_d]
        if back:
            print("  %s 다시 올라옴: +%.1fs" % (n, back[0] - t0))
    for n, path in (("V1", a.log1), ("V2", a.log2)):
        if path and os.path.exists(path):
            lines = [ln for ln in open(path, encoding="utf-8", errors="replace") if "drain" in ln]
            for ln in lines:
                mm = re.search(r"(draining: calls \d+ wait up to \S+|drain over: calls ended with BYE: \d+)", ln)
                if mm:
                    print("  %s 로그: %s" % (n, mm.group(1)))
    print()
    print("판정: 검사 %d개 중 실패 %d" % (checks, fails))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
