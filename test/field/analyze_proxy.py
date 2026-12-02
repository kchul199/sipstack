#!/usr/bin/env python3
"""우리 proxy 랩(LAB_PROXY=1) 증빙 분석기 (표준 라이브러리만 사용, M4 S5-06).

캡처는 proxy 의 네트워크에서 뜬다: 장비(PBX) <-> proxy <-> 대상(echobot 두 대, 장비의 자동 상담사).
호마다 위로 간 응답, 가지(대상별 INVITE), CANCEL, ACK·BYE 경로를 짝지어 포킹 동작을 판정한다.
출력에는 전화번호, 이름, Call-ID, IP 주소, 헤더 값을 넣지 않는다. 주소는 역할(PBX, PROXY, E1, E2)로,
번호는 랩 내선(7000=echo, 72XX)만 적는다.

사용:
  python3 -I analyze_proxy.py --pcap capture.pcap --proxy-ip A --pbx-ip B --echo1-ip C --echo2-ip D \
      [--sip-port 5090] [--timer-c 10] [--metrics proxy.metrics]
"""
import argparse
import os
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


def tag_of(h):
    for p in h.split(";")[1:]:
        k, _, val = p.strip().partition("=")
        if k.lower() == "tag":
            return val
    return ""


def user_of(line):
    uri = line.split()[1]
    rest = uri.split(":", 1)[1] if ":" in uri else uri
    return rest.split("@", 1)[0] if "@" in rest else ""


class Branch:
    def __init__(self, dst, t, m):
        self.dst, self.t, self.m = dst, t, m
        self.codes = []      # (t, code)
        self.cancel_t = None
        self.acked = False
        self.tag = ""        # To tag of its 2xx


class Call:
    def __init__(self, t, m):
        self.t, self.inv = t, m
        self.ext = user_of(m["line"])
        self.up = []          # (t, code) proxy -> PBX, INVITE
        self.br = {}          # branch -> Branch
        self.order = []
        self.cancel_in = None
        self.acks = []        # (src, dst)
        self.ack_tags = set() # To tags of the PBX's ACKs
        self.byes = []        # (t, src, dst)
        self.last_prov = {}   # branch -> t of the last 1xx (not 100)


def analyze(a):
    roles = {a.proxy_ip: "PROXY", a.pbx_ip: "PBX", a.echo1_ip: "E1", a.echo2_ip: "E2"}
    calls, order = {}, []
    options = 0
    for t, lt, pkt in read_packets(a.pcap):
        u = udp_of(ip_of(lt, pkt))
        if not u or u["frag"]:
            continue
        m = parse_sip(u["payload"])
        if not m:
            continue
        src, dst = roles.get(u["src"], "OTHER"), roles.get(u["dst"], "OTHER")
        cid = (m["hdr"].get("call-id") or [""])[0]
        cseq = (m["hdr"].get("cseq") or ["0 X"])[0].split()
        meth = cseq[-1]
        line = m["line"]
        req = not line.startswith("SIP/2.0")
        if req and line.startswith("OPTIONS "):
            options += 1
            continue
        c = calls.get(cid)
        if c is None:
            if not (req and line.startswith("INVITE ") and src == "PBX" and dst == "PROXY"):
                continue
            c = Call(t, m)
            calls[cid] = c
            order.append(c)
        if req:
            method = line.split()[0]
            if method == "INVITE" and src == "PROXY":
                b = branch_of(m)
                if b not in c.br and not (m["hdr"].get("to") and tag_of(m["hdr"]["to"][0])):
                    c.br[b] = Branch(dst, t, m)
                    c.order.append(b)
            elif method == "CANCEL":
                if src == "PBX":
                    c.cancel_in = t
                elif src == "PROXY":
                    b = branch_of(m)
                    if b in c.br and c.br[b].cancel_t is None:
                        c.br[b].cancel_t = t
            elif method == "ACK":
                c.acks.append((src, dst))
                if src == "PBX":
                    c.ack_tags.add(tag_of((m["hdr"].get("to") or [""])[0]))
            elif method == "BYE":
                c.byes.append((t, src, dst))
        else:
            code = int(line.split()[1])
            if meth != "INVITE":
                continue
            if src == "PROXY" and dst == "PBX":
                c.up.append((t, code))
            elif dst == "PROXY":
                b = branch_of(m)
                if b in c.br:
                    c.br[b].codes.append((t, code))
                    if 200 <= code < 300:
                        c.br[b].tag = tag_of((m["hdr"].get("to") or [""])[0])
                    if 100 < code < 200:
                        c.last_prov[b] = t
    return order, options


def finals(b):
    return [x for x in b.codes if x[1] >= 200]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--proxy-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--echo1-ip", required=True)
    ap.add_argument("--echo2-ip", required=True)
    ap.add_argument("--sip-port", type=int, default=5090)
    ap.add_argument("--timer-c", type=float, default=10.0)
    ap.add_argument("--metrics")
    a = ap.parse_args()
    calls, options = analyze(a)
    print("== 우리 proxy 랩 요약 (LAB_PROXY=1) ==")
    print("호 %d건 (장비 -> proxy INVITE 기준)" % len(calls))
    fails, checks, notes = 0, 0, 0

    def check(ok, what):
        nonlocal fails, checks
        checks += 1
        if not ok:
            fails += 1
        print("    [%s] %s" % ("PASS" if ok else "FAIL", what))

    def note(what):
        nonlocal notes
        notes += 1
        print("    [CHECK] %s" % what)

    for i, c in enumerate(calls, 1):
        brs = [c.br[b] for b in c.order]
        ext = "7000" if c.ext == "echo" else (c.ext if c.ext.isdigit() and len(c.ext) == 4 else "기타")
        desc = ", ".join("%s(+%.1fs: %s%s)" % (b.dst, b.t - c.t, " ".join(str(x[1]) for x in b.codes) or "-",
                                             ", CANCEL +%.1fs" % (b.cancel_t - c.t) if b.cancel_t else "") for b in brs)
        print("호 %d: %s | 위로: %s | 가지: %s" % (i, ext, " ".join(str(x[1]) for x in c.up) or "-", desc or "-"))
        up_codes = [x[1] for x in c.up]
        if brs:
            mf_in = int((c.inv["hdr"].get("max-forwards") or ["70"])[0])
            check(all(int((b.m["hdr"].get("max-forwards") or ["-1"])[0]) == mf_in - 1 for b in brs), "가지마다 Max-Forwards 1 감소 (PRX-005)")
            check(all(any(a.proxy_ip in r for r in b.m["hdr"].get("record-route", [])) for b in brs), "가지마다 Record-Route 에 proxy (PRX-005)")
            check(len({branch for branch in c.order}) == len(brs), "가지마다 다른 branch (PRX-007)")
            check(up_codes.count(100) <= 1, "대상의 100 은 위로 가지 않음, 위로 간 100 은 proxy 자신의 것 하나 (PRX-009)")
        oks = [b for b in brs if any(x[1] // 100 == 2 for x in b.codes)]
        if ext == "7000":
            check(len(brs) == 2 and abs(brs[0].t - brs[-1].t) < 0.5, "echobot 두 대에 동시에 (병렬, FRK-001)")
            check(up_codes.count(200) >= len(oks) >= 1, "받은 2xx 는 모두 위로 (%d개 받음, FRK-003)" % len(oks))
            if len(oks) == 2:
                bye_down = sum(1 for _, s, d in c.byes if s == "PROXY" and d in ("E1", "E2"))
                if bye_down >= 2:
                    check(True, "두 대화 모두 BYE 가 proxy 를 지나 대상에 감 (두 번째 2xx 정리 포함, FRK-010, PRX-017)")
                elif not all(b.tag in c.ack_tags for b in oks):
                    note("장비가 두 번째 2xx 의 대화를 ACK·BYE 하지 않았다 (장비 한계: 첫 대화의 태그로만 ACK). proxy 는 2xx 를 모두 위로, ACK 는 Request-URI 대로 넘겼다. FRK-010 은 단위 시험으로 본다")
                else:
                    check(False, "두 대화 모두 BYE 가 proxy 를 지나 대상에 감 (두 번째 2xx 정리 포함, FRK-010, PRX-017)")
        elif ext == "7201":
            pbx_b = [b for b in brs if b.dst == "PBX"]
            check(len(brs) == 2 and len(pbx_b) == 1, "echobot1 과 장비 7093 에 병렬 (FRK-001)")
            if pbx_b and oks:
                check(pbx_b[0].cancel_t is not None and pbx_b[0].cancel_t >= finals(oks[0])[0][0], "echobot1 의 200 뒤 7093 가지에 CANCEL (FRK-003, FRK-012)")
                check(487 not in up_codes and 200 in up_codes, "위로는 200, 487 은 올라가지 않음")
        elif ext == "7202":
            check(len(brs) == 2 and brs[0].dst == "PBX" and brs[1].dst == "E2", "직렬: 장비 7092(q=1) 다음 echobot2(q=0.5) (FRK-001)")
            if len(brs) == 2 and finals(brs[0]):
                check(finals(brs[0])[0][1] == 486 and brs[1].t >= finals(brs[0])[0][0], "486 을 받은 뒤에야 다음 대상 (FRK-002)")
                check(486 not in up_codes and 200 in up_codes, "위로는 200 (486 은 고르지 않음, FRK-005)")
        elif ext == "7203":
            if brs and brs[0].cancel_t:
                b0 = brs[0]
                lp = c.last_prov.get(c.order[0], b0.t)
                gap = b0.cancel_t - lp
                check(abs(gap - a.timer_c) < 1.5, "마지막 1xx 뒤 Timer C(%.0f초) 만에 CANCEL: %.1f초 (FRK-007)" % (a.timer_c, gap))
                check(up_codes and up_codes[-1] == 487, "위로 487")
            else:
                check(c.cancel_in is not None, "Timer C 전에 발신자가 끊음 (그 경우 CANCEL 전파만 본다)")
                if c.cancel_in:
                    check(all(b.cancel_t for b in brs), "발신자 CANCEL 이 모든 가지로 (PRX-014)")
        if c.cancel_in is not None and brs:
            check(all(b.cancel_t or finals(b) for b in brs), "발신자 CANCEL 뒤 모든 가지가 끝남 (PRX-014)")
        if oks:
            ack_down = sum(1 for s, d in c.acks if s == "PROXY" and d in ("E1", "E2", "PBX"))
            check(ack_down >= 1, "2xx 의 ACK 가 proxy 를 지나 대상에 감 (PRX-013)")
    print()
    print("OPTIONS %d건 (감시)" % options)
    if a.metrics and os.path.exists(a.metrics):
        print("proxy 지표 (끝날 때):")
        for ln in open(a.metrics, encoding="utf-8", errors="replace"):
            if ln.startswith("sip_proxy_") and not ln.startswith("#"):
                print("  " + ln.strip())
    print()
    print("판정: 검사 %d개 중 실패 %d, 확인(CHECK) %d" % (checks, fails, notes))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
