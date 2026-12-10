#!/usr/bin/env python3
"""M5 S5 랩 증빙 분석기 (LAB_M5=1 과 LAB_PROXY=1 LAB_HIDE=1, 표준 라이브러리만).

m5 (CMP-008, OUT-009):
  - vbgw -> PBX REGISTER 수와 200 수, Contact 에 +sip.instance·reg-id, Supported: outbound
  - PBX -> vbgw 새 INVITE 가 등록한 Contact 로 왔는가: Request-URI 의 host:port 가 등록 Contact 와 같다.
    Asterisk 는 Dial(PJSIP/7090@echobot) 에서 Contact 의 사용자부를 번호로 바꾼다(sip:7090@<등록 주소>).
    고정 contact 가 없는 aor 이므로(up.sh) 그 주소로 온 호는 등록에서 왔다
  - vbgw -> PBX B 레그 INVITE 의 프로파일 표시: Supported 100rel, Session-Expires, Remote-Party-ID, ulaw 먼저.
    Remote-Party-ID 는 A 레그에 P-Asserted-Identity 가 있을 때만 요구한다(받은 PAI 로만 만든다, 게이트 R4).
    A 레그는 바로 앞의 PBX -> vbgw 새 INVITE 로 본다(랩은 호를 하나씩 건다)
  - 재등록: REGISTER 가 답 없이 끝난 구간(망에서 뗀 동안) 뒤에 다시 200
hide (SBC-028):
  - proxy -> echobot 메시지의 Via, Record-Route, Route 와 장비 이름 헤더에 PBX 주소가 0건, 요청의 Via 는 1개
    (From, To, Contact 와 SDP 는 proxy 가 바꾸지 않는다: 그것까지 가리려면 B2BUA)
  - proxy -> PBX 503(Retry-After) 수 (상한을 넘은 INVITE)
출력에는 번호, Call-ID, 주소를 넣지 않는다.

  python3 -I analyze_m5.py --mode m5 --pcap capture.pcap --sig-ip A --pbx-ip P
  python3 -I analyze_m5.py --mode hide --pcap capture.pcap --sig-ip A --pbx-ip P --echo-ips E1,E2
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_evidence import ip_of, parse_sip, read_packets, udp_of  # noqa: E402


def sip_packets(path):
    for t, lt, pkt in read_packets(path):
        u = udp_of(ip_of(lt, pkt))
        if not u or u["frag"]:
            continue
        m = parse_sip(u["payload"])
        if m:
            yield t, u, m


def h(m, name):
    return (m["hdr"].get(name) or [""])[0]


def hostport(uri_text):
    """host:port of the first sip/sips URI in a header value or request line (lower case)."""
    mt = re.search(r"sips?:(?:[^@>;\s]*@)?([^;>\s]+)", uri_text)
    return mt.group(1).lower() if mt else None


def m5(a):
    regs = oks = inst = 0
    unanswered_gap = False
    last_reg_t = None
    last_ok_t = None
    reregistered = False
    pbx_invites_to_contact = 0
    b_invites = prof = 0
    reg_hp = None  # host:port of the Contact vbgw registered
    a_pai = True   # the last new A leg INVITE carried P-Asserted-Identity
    for t, u, m in sip_packets(a.pcap):
        line = m["line"]
        cseq = h(m, "cseq")
        if u["src"] == a.sig_ip and u["dst"] == a.pbx_ip and line.startswith("REGISTER "):
            regs += 1
            c = h(m, "contact")
            if "+sip.instance=" in c and "reg-id=" in c and "outbound" in h(m, "supported"):
                inst += 1
            reg_hp = hostport(c) or reg_hp
            if last_ok_t is not None and t - last_ok_t > 70:  # Expires 60: a refresh that got no answer for a while
                unanswered_gap = True
            last_reg_t = t
        elif u["src"] == a.pbx_ip and u["dst"] == a.sig_ip and line.startswith("SIP/2.0 200") and cseq.endswith("REGISTER"):
            oks += 1
            if unanswered_gap:
                reregistered = True
            last_ok_t = t
        elif u["src"] == a.pbx_ip and u["dst"] == a.sig_ip and line.startswith("INVITE ") and ";tag=" not in h(m, "to"):
            a_pai = h(m, "p-asserted-identity") != ""
            if line.startswith("INVITE sip:vbgw@") or (reg_hp and hostport(line) == reg_hp):
                pbx_invites_to_contact += 1
        elif u["src"] == a.sig_ip and u["dst"] == a.pbx_ip and line.startswith("INVITE "):
            b_invites += 1
            body = m["body"]
            ok = ("100rel" in ",".join(m["hdr"].get("supported", [])) and h(m, "session-expires").startswith("1800")
                  and (h(m, "remote-party-id") != "" or not a_pai))
            pu, pa = body.find("a=rtpmap:0 "), body.find("a=rtpmap:8 ")
            if ok and pu >= 0 and (pa < 0 or pu < pa):
                prof += 1
    print("== M5 S5 (LAB_M5=1) ==")
    print("REGISTER 보냄: %d, 그중 Outbound 표시(+sip.instance, reg-id, Supported outbound): %d" % (regs, inst))
    print("REGISTER 200: %d" % oks)
    print("PBX -> vbgw INVITE 가 등록 Contact 로 옴: %d" % pbx_invites_to_contact)
    print("B 레그 INVITE: %d, 그중 asterisk 프로파일 표시(100rel, Session-Expires 1800, Remote-Party-ID, ulaw 먼저): %d" % (b_invites, prof))
    print("망에서 뗀 뒤 재등록: %s" % ("있음" if reregistered else "없음(flap.sh 를 돌렸는가?)"))
    good = regs > 0 and inst == regs and oks > 0 and pbx_invites_to_contact > 0 and (b_invites == 0 or prof == b_invites)
    print("판정(OUT-009 등록·호, CMP-008 프로파일): %s" % ("PASS" if good and reregistered else ("부분 PASS(재등록 미확인)" if good else "FAIL")))
    return 0 if good else 1


def hide(a):
    echoes = set(a.echo_ips.split(","))
    to_inner = leaks = multi_via = 0
    rejected = 0
    for _, u, m in sip_packets(a.pcap):
        if u["src"] == a.sig_ip and u["dst"] in echoes:
            to_inner += 1
            # what a proxy can hide (SBC-016..019); From, To and Contact stay as the caller wrote
            # them (the next hop needs the Contact), so a B2BUA is what hides those
            heads = "\n".join(k + ": " + v for k, vs in m["hdr"].items() for v in vs
                              if k in ("via", "record-route", "route", "user-agent", "server", "warning", "organization", "call-info", "error-info"))
            if a.pbx_ip in heads or "asterisk" in heads.lower():
                leaks += 1
            if m["line"].split(" ")[0] != "SIP/2.0" and len(m["hdr"].get("via", [])) != 1:
                multi_via += 1
        if u["src"] == a.sig_ip and u["dst"] == a.pbx_ip and m["line"].startswith("SIP/2.0 503") and h(m, "retry-after"):
            rejected += 1
    print("== 은닉 모드 (LAB_PROXY=1 LAB_HIDE=1) ==")
    print("proxy -> echobot 메시지: %d" % to_inner)
    print("그중 Via·Record-Route·Route·장비 이름 헤더에 PBX 주소나 장비 이름이 있음: %d (0 이어야 한다)" % leaks)
    print("요청인데 Via 가 1개가 아님: %d (0 이어야 한다)" % multi_via)
    print("상한을 넘어 503(Retry-After)으로 거부한 INVITE: %d (7203 울리는 동안 7000 을 걸었으면 1 이상)" % rejected)
    good = to_inner > 0 and leaks == 0 and multi_via == 0
    print("판정(SBC-028 은닉): %s, 상한: %s" % ("PASS" if good else "FAIL", "PASS" if rejected > 0 else "미확인"))
    return 0 if good else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["m5", "hide"], required=True)
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--sig-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--echo-ips", default="")
    a = ap.parse_args()
    sys.exit(m5(a) if a.mode == "m5" else hide(a))


if __name__ == "__main__":
    main()
