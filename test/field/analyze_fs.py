#!/usr/bin/env python3
"""LAB_FS=1 랩 캡처 판정 (M6 S2: IOP-001~003, CMP-009). 표준 라이브러리만.

  - IOP-002 등록: vbgw -> FreeSWITCH REGISTER, 401 뒤 인증한 REGISTER 의 200
  - IOP-001 직접 호: FreeSWITCH -> vbgw UDP INVITE(7000, 71XX) 의 200 과 BYE
  - IOP-002 등록 경로: Request-URI 사용자가 vbgw 인 INVITE(7300, 등록된 Contact)의 200
  - CMP-009 B 레그: vbgw -> FreeSWITCH INVITE 에 Supported 100rel, Session-Expires, P-Asserted-Identity
  - IOP-003 TLS·SRTP: TCP 5091 TLS 레코드가 있고, RTP 흐름마다 크기가 평문(172)과 SRTP(182·176) 중 하나뿐이며, SRTP 흐름이 하나 이상
출력에는 번호, Call-ID, 주소를 넣지 않는다.

  python3 -I analyze_fs.py --pcap capture.pcap --sig-ip A --media-ip M --pbx-ip P --rtp-min 40000 --rtp-max 40099
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_evidence import ip_of, parse_sip, read_packets, udp_of  # noqa: E402
from analyze_secure import tcp_of  # noqa: E402


def h(m, name):
    return (m["hdr"].get(name) or [""])[0]


def ruri_user(m):
    mm = re.match(r"^\S+\s+sips?:([^@;>\s]+)@", m["line"])
    return mm.group(1) if mm else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--sig-ip", required=True)
    ap.add_argument("--media-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--rtp-min", type=int, required=True)
    ap.add_argument("--rtp-max", type=int, required=True)
    a = ap.parse_args()
    reg = {"sent": 0, "401": 0, "200": 0}
    inv = {}  # call-id -> (kind, final code)
    byes = 0
    bleg = {"n": 0, "100rel": 0, "se": 0, "pai": 0}
    tls = 0
    flows = {}  # (pbx port, media port) -> {size: n}
    for _, lt, pkt in read_packets(a.pcap):
        ip = ip_of(lt, pkt)
        u = udp_of(ip)
        if u and not u["frag"]:
            pair = {u["src"], u["dst"]}
            if pair == {a.pbx_ip, a.media_ip}:
                mp = u["sport"] if u["src"] == a.media_ip else u["dport"]
                pp = u["dport"] if u["src"] == a.media_ip else u["sport"]
                d = u["payload"]
                if a.rtp_min <= mp <= a.rtp_max and len(d) >= 12 and d[0] >> 6 == 2 and not (200 <= d[1] <= 204):
                    f = flows.setdefault((pp, mp), {})
                    f[len(d)] = f.get(len(d), 0) + 1
                continue
            if pair != {a.pbx_ip, a.sig_ip}:
                continue
            m = parse_sip(u["payload"])
            if not m:
                continue
            start = m["line"]
            cseq = h(m, "cseq")
            cid = h(m, "call-id")
            if start.startswith("REGISTER") and u["src"] == a.sig_ip:
                reg["sent"] += 1
            elif start.startswith("SIP/2.0") and cseq.endswith("REGISTER"):
                code = start.split()[1]
                if code in reg:
                    reg[code] += 1
            elif start.startswith("INVITE") and u["src"] == a.pbx_ip:
                user = ruri_user(m)
                kind = "registered" if user == "vbgw" else ("bot" if user.startswith("71") else ("agent" if user == "7000" else "other"))
                inv.setdefault(cid, [kind, 0])
            elif start.startswith("INVITE") and u["src"] == a.sig_ip and not h(m, "to").count("tag="):
                bleg["n"] += 1
                bleg["100rel"] += "100rel" in ",".join(m["hdr"].get("supported", []))
                bleg["se"] += bool(h(m, "session-expires"))
                bleg["pai"] += bool(h(m, "p-asserted-identity"))
            elif start.startswith("SIP/2.0") and cseq.endswith("INVITE") and cid in inv and u["src"] == a.sig_ip:
                code = int(start.split()[1])
                if code >= 200:
                    inv[cid][1] = code
            elif start.startswith("BYE"):
                byes += 1
            continue
        t = tcp_of(ip)
        if t:
            src, sp, dst, dp, data = t
            if {src, dst} == {a.pbx_ip, a.sig_ip} and 5091 in (sp, dp) and data and data[0] in (0x16, 0x17):
                tls += 1
    def ok_of(kind):
        return sum(1 for k, c in inv.values() if k == kind and c == 200)
    plain_flows = sum(1 for f in flows.values() if 172 in f and not (182 in f or 176 in f))
    srtp_flows = sum(1 for f in flows.values() if (182 in f or 176 in f) and 172 not in f)
    mixed = sum(1 for f in flows.values() if 172 in f and (182 in f or 176 in f))
    checks = [
        ("IOP-002 REGISTER 401 뒤 200", reg["401"] > 0 and reg["200"] > 0, f"보냄 {reg['sent']}, 401 {reg['401']}, 200 {reg['200']}"),
        ("IOP-001 7000(상담사 브리지) 200", ok_of("agent") > 0, f"{ok_of('agent')}"),
        ("IOP-001 71XX(봇) 200", ok_of("bot") > 0, f"{ok_of('bot')}"),
        ("IOP-001 BYE", byes > 0, f"{byes}"),
        ("IOP-002 등록된 Contact(7300) 200", ok_of("registered") > 0, f"{ok_of('registered')}"),
        ("CMP-009 B 레그 100rel·Session-Expires·PAI", bleg["n"] > 0 and bleg["100rel"] == bleg["n"] and bleg["se"] == bleg["n"] and bleg["pai"] == bleg["n"],
         f"B 레그 {bleg['n']}: 100rel {bleg['100rel']}, Session-Expires {bleg['se']}, PAI {bleg['pai']}"),
        ("IOP-003 TLS 레코드(5091)", tls > 0, f"{tls}"),
        ("IOP-003 SRTP 흐름, 섞인 흐름 0", srtp_flows > 0 and mixed == 0, f"SRTP {srtp_flows}, 평문 {plain_flows}, 섞임 {mixed}"),
    ]
    print("== LAB_FS 캡처 판정 (IOP-001~003, CMP-009) ==")
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    allok = all(ok for _, ok, _ in checks)
    print("전체:", "PASS" if allok else "FAIL")
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
