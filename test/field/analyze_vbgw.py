#!/usr/bin/env python3
"""VBGW 두 프로세스 랩(LAB_VBGW=1) 증빙 분석기 (표준 라이브러리만 사용).

A 레그(장비 -> vbgw)와 B 레그(vbgw -> 장비, 상담사)를 짝지어 B2BUA 동작을 판정한다.
출력에는 전화번호, 이름, Call-ID, 실제 IP 주소, 헤더 값을 넣지 않는다.
주소는 역할(SIG=vbgw, MEDIA=vbgw-media, PBX=장비)로만, 헤더는 이름만 적는다.

사용:
  python3 -I analyze_vbgw.py --pcap capture.pcap --sig-ip A --media-ip M --pbx-ip B \
      --sip-port 5090 --rtp-min 40000 --rtp-max 40099 [--stats vbgw.stats.jsonl] [--media-stats media.stats.jsonl]
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from analyze_evidence import ip_of, parse_sdp, parse_sip, read_packets, udp_of  # noqa: E402

# B 레그 INVITE 에 있어도 되는 헤더 (우리가 만드는 것 + 허용 목록 B2B-004)
OWN = {"via", "max-forwards", "from", "to", "call-id", "cseq", "contact", "content-type", "content-length",
       "allow", "supported", "user-agent", "session-expires", "min-se", "require", "accept"}
PASS = {"p-asserted-identity", "privacy", "diversion", "history-info", "user-to-user"}


class Leg:
    def __init__(self, cid, side, t):
        self.cid, self.side, self.t = cid, side, t  # side "A": PBX 가 걸었다, "B": 우리가 걸었다
        self.invite = None
        self.final = None
        self.final_t = None
        self.prov = 0
        self.answer_sdp = None   # A: 우리 200 의 SDP, B: 상대 200 의 SDP
        self.offer_sdp = None    # A: 상대 INVITE 의 SDP, B: 우리 INVITE 의 SDP
        self.acked = False
        self.cancel = None       # 보낸 쪽 역할
        self.bye = []            # (t, 보낸 쪽, 응답 코드)
        self.reinv = []          # (t, 보낸 쪽, 방향)
        self.first_cseq = None
        self.orig = None         # 첫 INVITE 를 보낸 쪽 역할
        self.prov_t = None       # 첫 1xx(100 제외) 시각
        self.refers = []         # (t, 보낸 쪽, Replaces 있음, 응답 코드)
        self.notify = []         # sipfrag 상태 코드
        self.transfers = []      # 봇 전환으로 응답 뒤 생긴 B 레그


def analyze(a):
    roles = {a.sig_ip: "SIG", a.media_ip: "MEDIA", a.pbx_ip: "PBX"}
    legs, order = {}, []
    rtp = {}  # (media 포트, 방향 "in"/"out") -> 패킷 수
    a.last_sip = None
    sip_n = 0
    for t, lt, pkt in read_packets(a.pcap):
        u = udp_of(ip_of(lt, pkt))
        if not u or u["frag"]:
            continue
        if u["src"] == a.media_ip and a.rtp_min <= u["sport"] <= a.rtp_max:
            rtp[(u["sport"], "out")] = rtp.get((u["sport"], "out"), 0) + 1
            continue
        if u["dst"] == a.media_ip and a.rtp_min <= u["dport"] <= a.rtp_max:
            rtp[(u["dport"], "in")] = rtp.get((u["dport"], "in"), 0) + 1
            continue
        m = parse_sip(u["payload"])
        if not m:
            continue
        sip_n += 1
        a.last_sip = t
        src = roles.get(u["src"], "OTHER")
        cid = (m["hdr"].get("call-id") or [""])[0]
        cseq = (m["hdr"].get("cseq") or ["0 X"])[0].split()
        num, meth = int(cseq[0]), cseq[-1]
        line = m["line"]
        req = not line.startswith("SIP/2.0")
        leg = legs.get(cid)
        if leg is None:
            if not (req and line.startswith("INVITE ")):
                continue
            leg = Leg(cid, "A" if src == "PBX" else "B", t)
            leg.orig = src
            legs[cid] = leg
            order.append(leg)
        if req:
            method = line.split()[0]
            if method == "INVITE":
                if leg.invite is None:
                    leg.invite, leg.first_cseq = m, num
                    leg.offer_sdp = parse_sdp(m["body"]) if m["body"] else None
                elif src != leg.orig or num != leg.first_cseq:  # CSeq 는 방향마다 따로 센다
                    sd = parse_sdp(m["body"]) if m["body"] else {"dir": None}
                    leg.reinv.append((t, src, sd["dir"] or "sendrecv"))
            elif method == "ACK" and src == leg.orig and num == leg.first_cseq:
                leg.acked = True
            elif method == "CANCEL":
                leg.cancel = src
            elif method == "BYE":
                leg.bye.append([t, src, None])
            elif method == "REFER":
                rt = (m["hdr"].get("refer-to") or [""])[0]
                leg.refers.append([t, src, "Replaces=" in rt, None])
            elif method == "NOTIFY":
                b = m["body"].strip().split(" ")
                if len(b) >= 2 and b[0] == "SIP/2.0" and b[1].isdigit():
                    leg.notify.append(int(b[1]))
        else:
            code = int(line.split()[1])
            if meth == "INVITE" and num == leg.first_cseq and src != leg.orig:
                if code < 200:
                    if code != 100:
                        leg.prov += 1
                        if leg.prov_t is None:
                            leg.prov_t = t
                elif leg.final is None:
                    leg.final, leg.final_t = code, t
                    if code < 300 and m["body"]:
                        leg.answer_sdp = parse_sdp(m["body"])
            elif meth == "BYE" and leg.bye and leg.bye[-1][2] is None:
                leg.bye[-1][2] = code
            elif meth == "REFER" and leg.refers and leg.refers[-1][3] is None:
                leg.refers[-1][3] = code

    # A 레그마다 그 뒤에 처음 생긴 B 레그를 짝짓는다
    pairs, used = [], set()
    for x in order:
        if x.side != "A":
            continue
        b = None
        for y in order:
            if y.side == "B" and id(y) not in used and y.t >= x.t and (x.final_t is None or y.t <= x.final_t):
                b = y
                used.add(id(y))
                break
        pairs.append((x, b))
    # 응답 뒤에 생긴 B 레그는 그 A 레그의 봇 전환이다 (브리지, 주의 깊은 전환)
    for y in order:
        if y.side != "B" or id(y) in used:
            continue
        for x, b in pairs:
            end = x.bye[0][0] if x.bye else float("inf")
            if b is None and x.final == 200 and x.final_t <= y.t <= end:
                x.transfers.append(y)
                used.add(id(y))
                break

    out, verdict = [], []

    def v(level, text):
        verdict.append((level, text))
        out.append("  [%s] %s" % (level, text))

    out.append("== VBGW 두 프로세스 랩 요약 ==")
    out.append("SIP 메시지 %d개, A 레그 %d개, B 레그 %d개, 짝 없는 B 레그 %d개" % (
        sip_n, sum(1 for x in order if x.side == "A"), sum(1 for x in order if x.side == "B"),
        sum(1 for x in order if x.side == "B" and id(x) not in used)))
    for i, (A, B) in enumerate(pairs, 1):
        out.append("")
        bot = B is None and a.bot
        kind = "B2BUA" if B else ("봇" if bot else "에코(B 레그 없음)")
        out.append("호 %d (%s): A 최종 %s, A 1xx %d개%s" % (i, kind, A.final, A.prov,
                   "" if not B else ", B 최종 %s, B 1xx %d개" % (B.final, B.prov)))
        if bot:
            botcall(A, a, rtp, v, out)
            continue
        if B is None:
            if A.final == 200 and A.answer_sdp:
                v("PASS" if A.answer_sdp["c"] == a.media_ip else "FAIL", "200 SDP 주소가 MEDIA 다 (MCT-001)")
                port = A.answer_sdp["m"][0][0] if A.answer_sdp["m"] else 0
                pin, pout = rtp.get((port, "in"), 0), rtp.get((port, "out"), 0)
                v("PASS" if pin and pout >= pin * 0.8 else "CHECK", "에코: MEDIA 수신 %d, 송신 %d" % (pin, pout))
            elif A.final:
                v("CHECK", "에코 모드 호가 %d 로 끝났다" % A.final)
            continue
        inv = B.invite
        # B2B-002: 새 Call-ID
        v("PASS" if B.cid != A.cid and A.cid not in B.cid else "FAIL", "B 레그 Call-ID 가 A 와 다르고 A 를 담지 않는다 (B2B-002)")
        # B2B-003: Via, Contact, Route 가 A 에서 넘어오지 않는다
        vias = inv["hdr"].get("via", [])
        rr = inv["hdr"].get("record-route", []) + inv["hdr"].get("route", [])
        v("PASS" if len(vias) == 1 and not rr else "FAIL", "B INVITE 의 Via %d개, Route/Record-Route %d개 (B2B-003)" % (len(vias), len(rr)))
        # B2B-004: 허용 목록 밖 헤더
        extra = sorted(h for h in inv["hdr"] if h not in OWN and h not in PASS)
        passed = sorted(h for h in inv["hdr"] if h in PASS)
        a_pai = "p-asserted-identity" in A.invite["hdr"]
        v("PASS" if not extra else "FAIL", "B INVITE 의 넘긴 헤더: %s, 목록 밖: %s (B2B-004)" % (
            ", ".join(passed) or "없음", ", ".join(extra) or "없음"))
        if a_pai:
            v("PASS" if "p-asserted-identity" in inv["hdr"] else "CHECK", "A 의 PAI 가 B 로 넘어갔다 (B2B-004, 신뢰 장비)")
        # B2B-005: 1xx 중복 없음
        v("PASS" if A.prov <= max(1, B.prov) and (B.prov == 0 or A.prov >= 1) else "FAIL",
          "B 1xx %d개 -> A 1xx %d개 (B2B-005)" % (B.prov, A.prov))
        # B2B-011: 레그마다 SDP, 주소는 MEDIA
        if B.offer_sdp:
            v("PASS" if B.offer_sdp["c"] == a.media_ip else "FAIL", "B INVITE SDP 주소가 MEDIA 다 (B2B-011)")
        if B.final == 200:
            # B2B-006: B 200 뒤에 A 200, 양쪽 ACK
            v("PASS" if A.final == 200 and A.final_t >= B.final_t else "FAIL", "B 200 다음에 A 200 (B2B-006)")
            v("PASS" if A.acked and B.acked else "FAIL", "두 레그 모두 ACK (A %s, B %s)" % (A.acked, B.acked))
            if A.answer_sdp:
                ap = A.answer_sdp["m"][0][0] if A.answer_sdp["m"] else 0
                bp = B.offer_sdp["m"][0][0] if B.offer_sdp and B.offer_sdp["m"] else 0
                v("PASS" if A.answer_sdp["c"] == a.media_ip and ap != bp else "FAIL",
                  "A 200 SDP 주소가 MEDIA, 레그마다 다른 포트 (B2B-011)")
                ain, aout = rtp.get((ap, "in"), 0), rtp.get((ap, "out"), 0)
                bin_, bout = rtp.get((bp, "in"), 0), rtp.get((bp, "out"), 0)
                out.append("  RTP: A 레그 수신 %d / 송신 %d, B 레그 수신 %d / 송신 %d" % (ain, aout, bin_, bout))
                r1 = bout / ain if ain else 0
                r2 = aout / bin_ if bin_ else 0
                v("PASS" if ain and bin_ and r1 >= 0.9 and r2 >= 0.9 else "FAIL",
                  "브리지 중계율 A->B %.0f%%, B->A %.0f%% (ANC-001)" % (r1 * 100, r2 * 100))
        elif B.final and B.final >= 300:
            if A.cancel:
                v("PASS" if B.cancel == "SIG" and A.final == 487 else "FAIL",
                  "A CANCEL -> B CANCEL(%s), A 최종 %s (B2B-008)" % (B.cancel or "없음", A.final))
            else:
                v("PASS" if A.final == B.final else "CHECK", "B 실패 %s -> A %s (B2B-007, 기본 그대로)" % (B.final, A.final))
        elif B.final is None:
            v("CHECK", "B 레그 최종 응답이 캡처에 없다")
        # B2B-009: 한쪽 BYE 가 다른 쪽 BYE 로
        if A.bye or B.bye:
            first = min((x for x in (A.bye[:1] + B.bye[:1])), key=lambda b: b[0])
            from_leg = "A" if A.bye and A.bye[0] is first else "B"
            other = B if from_leg == "A" else A
            ok = other.bye and other.bye[0][1] == "SIG" and other.bye[0][0] - first[0] < 2 and first[2] == 200 and other.bye[0][2] == 200
            v("PASS" if ok else "FAIL", "%s 레그 쪽(%s)이 끊음 -> 다른 레그 BYE %s, 응답 %s/%s (B2B-009)" % (
                from_leg, "장비" if first[1] == "PBX" else "vbgw", "있음" if other.bye else "없음",
                first[2], other.bye[0][2] if other.bye else "-"))
        elif B.final == 200:
            v("CHECK", "BYE 가 캡처에 없다 (통화 중에 down.sh 를 했나)")
        # B2B-012: hold 가 다른 쪽 re-INVITE 로
        for leg, peer in ((A, B), (B, A)):
            for t, src, d in leg.reinv:
                if src != "PBX":
                    continue
                want = {"sendonly": "sendonly", "inactive": "inactive", "recvonly": "sendonly"}.get(d, "sendrecv")
                got = [x for x in peer.reinv if x[1] == "SIG" and 0 <= x[0] - t < 2]
                v("PASS" if got and got[0][2] == want else "FAIL",
                  "%s 레그 re-INVITE(%s) -> 다른 레그 re-INVITE(%s) (B2B-012)" % (leg.side, d, got[0][2] if got else "없음"))

    for name, path, keys in (("vbgw", a.stats, ("legs", "pairs", "b_legs", "removed", "refused")),
                             ("vbgw-media", a.media_stats, ("calls", "allocs", "starts", "releases", "lease_expired", "renewed", "orphans", "refused"))):
        if not path or not os.path.exists(path):
            continue
        last = None
        with open(path) as f:
            for ln in f:
                try:
                    last = json.loads(ln)
                except ValueError:
                    pass
        out.append("")
        if last:
            out.append("%s 마지막 통계: %s" % (name, ", ".join("%s=%s" % (k, last.get(k)) for k in keys)))
            left = last.get("legs" if name == "vbgw" else "calls")
            stale = False
            try:
                import datetime
                st = datetime.datetime.fromisoformat(last["t"].replace("Z", "+00:00")).timestamp()
                stale = a.last_sip is not None and st < a.last_sip
            except (KeyError, ValueError):
                pass
            if left and stale: # the line was printed before the last call ended (lab 20261202-124103)
                v("CHECK", "%s 에 남은 호 %s: 마지막 통계 줄이 마지막 SIP 메시지보다 먼저 찍혔다(통계 간격). 판정할 수 없음" % (name, left))
            else:
                v("PASS" if left == 0 else "FAIL", "%s 에 남은 호 %s (B2B-009, MCT-015)" % (name, left))
            if name == "vbgw-media" and last.get("lease_expired"):
                v("FAIL", "임대 만료로 미디어가 스스로 정리한 레그 %s개: 시그널링이 정리하지 못했거나 갱신이 끊겼다 (MCT-006)" % last.get("lease_expired"))
        else:
            out.append("%s 통계 줄이 없다" % name)
    if a.media_stats and os.path.exists(a.media_stats):
        for ln in open(a.media_stats):
            if '"bot_sessions"' in ln:
                try:
                    botlog.media_bot = json.loads(ln)
                except ValueError:
                    pass
    botlog(a.bot_log, out, v)
    n = {k: sum(1 for l, _ in verdict if l == k) for k in ("PASS", "FAIL", "CHECK")}
    out.append("")
    out.append("판정: PASS %d, FAIL %d, CHECK %d" % (n["PASS"], n["FAIL"], n["CHECK"]))
    return "\n".join(out), verdict


def botcall(A, a, rtp, v, out):
    """봇이 받은 호: D-28(180 다음 200), 봇 소리, 봇이 요청한 전환."""
    if A.final != 200:
        v("CHECK" if A.final else "FAIL", "봇 호가 %s 로 끝났다 (봇 엔진 연결 실패면 503, VBG-010)" % A.final)
        return
    v("PASS" if A.prov_t is not None and A.prov_t <= A.final_t else "FAIL", "180 다음 200: 봇이 연결된 뒤 받았다 (D-28)")
    port = A.answer_sdp["m"][0][0] if A.answer_sdp and A.answer_sdp["m"] else 0
    v("PASS" if A.answer_sdp and A.answer_sdp["c"] == a.media_ip else "FAIL", "200 SDP 주소가 MEDIA 다")
    pin, pout = rtp.get((port, "in"), 0), rtp.get((port, "out"), 0)
    v("PASS" if pin and pout else "FAIL", "봇 호 RTP: 수신 %d, 송신 %d (봇 소리와 에코)" % (pin, pout))
    for B in A.transfers:
        att = [r for r in A.refers if r[1] == "SIG" and r[2]]
        kind = "주의 깊은 전환" if att else "브리지 전환"
        out.append("  봇 %s: 상담사 레그 최종 %s" % (kind, B.final))
        v("PASS" if B.cid != A.cid else "FAIL", "상담사 레그 Call-ID 가 A 와 다르다 (B2B-002)")
        if B.final != 200:
            stayed = not A.bye or A.bye[0][0] > (B.final_t or 0) + 1
            v("PASS" if stayed else "FAIL", "상담사 실패(%s) 뒤 발신자는 봇과 남았다 (VBG-006)" % B.final)
            continue
        if att:
            r = att[0]
            v("PASS" if r[3] == 202 or (r[3] and 200 <= r[3] < 300) else "FAIL", "REFER(Replaces) 응답 %s (RFR-016)" % r[3])
            v("PASS" if 200 in A.notify else "CHECK", "NOTIFY sipfrag %s (주의 깊은 전환 결과)" % (A.notify or "없음"))
            ends = A.bye and A.bye[0][1] == "SIG"
            v("PASS" if ends else "CHECK", "전환 뒤 우리가 A 레그 BYE (RFR-009)")
            v("PASS" if B.bye else "CHECK", "상담 레그가 정리됐다 (상담사 쪽 Replaces 뒤 BYE)")
        else:
            bp = B.offer_sdp["m"][0][0] if B.offer_sdp and B.offer_sdp["m"] else 0
            bin_, bout = rtp.get((bp, "in"), 0), rtp.get((bp, "out"), 0)
            v("PASS" if bin_ and bout else "FAIL", "브리지 뒤 상담사 레그 RTP: 수신 %d, 송신 %d (ANC-001)" % (bin_, bout))
    blind = [r for r in A.refers if r[1] == "SIG" and not r[2]]
    for r in blind:
        out.append("  봇 REFER 전환: REFER 응답 %s, NOTIFY %s" % (r[3], A.notify or "없음"))
        v("PASS" if r[3] and 200 <= r[3] < 300 else "CHECK", "봇 요청 REFER 응답 %s (VBG-006)" % r[3])
    if A.bye:
        first = A.bye[0]
        out.append("  끝: %s 이 BYE, 응답 %s" % ("장비" if first[1] == "PBX" else "vbgw", first[2]))


def botlog(path, out, v):
    """봇 엔진 세션 기록(번호 없음): 전송, 프레임 수, 끝난 이유."""
    if not path or not os.path.exists(path):
        return
    rows = []
    mstats = getattr(botlog, "media_bot", None)
    with open(path) as f:
        for ln in f:
            try:
                rows.append(json.loads(ln))
            except ValueError:
                pass
    out.append("")
    out.append("봇 엔진 세션 %d개 (랩 안 봇 엔진 컨테이너 기록)" % len(rows))
    if mstats:
        out.append("미디어 프로세스의 봇 연결: 세션 %s, 연결 실패 %s, 토큰 거부 %s, 끊김 %s, 프로토콜 오류 %s, 봇에 보낸 프레임 %s, 버림 %s, 재생 %s" % tuple(
            mstats.get(k) for k in ("bot_sessions", "bot_connect_failed", "bot_auth_failed", "bot_lost", "bot_protocol_errors", "to_bot", "to_bot_dropped", "played")))
        if not rows and mstats.get("bot_sessions"):
            out.append("  봇 세션이 랩 밖 봇 엔진으로 갔다(LAB_BOT_URL, 14.2장): 그쪽 터미널의 세션 줄로 확인한다")
        v("PASS" if not (mstats.get("bot_connect_failed") or mstats.get("bot_lost") or mstats.get("bot_protocol_errors")) else "CHECK",
          "봇 연결 실패·끊김·프로토콜 오류 없음 (VBG-010)")
    for r in rows:
        out.append("  세션 %s: %s, 받은 프레임 %s, 보낸 프레임 %s, DTMF %s개, 전환 결과 %s, 끝 %s" % (
            r.get("session"), r.get("transport"), r.get("frames_in"), r.get("frames_out"), r.get("digits"),
            ("%s/%s" % (r.get("transfer_ok"), r.get("transfer_code"))) if r.get("transfer_results") else "-", r.get("end")))
        v("PASS" if r.get("frames_in", 0) > 0 and r.get("end") else "FAIL", "봇 세션 %s: 소리를 받았고 end(%s)로 끝났다 (VBG-001, VBG-007)" % (r.get("session"), r.get("end")))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--sig-ip", required=True)
    ap.add_argument("--media-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--sip-port", type=int, default=5090)
    ap.add_argument("--rtp-min", type=int, required=True)
    ap.add_argument("--rtp-max", type=int, required=True)
    ap.add_argument("--stats")
    ap.add_argument("--media-stats")
    ap.add_argument("--bot", action="store_true", help="vbgw ran with -bot: calls without a B leg are bot calls")
    ap.add_argument("--bot-log", help="bot engine session lines (botengine stdout)")
    a = ap.parse_args()
    text, verdict = analyze(a)
    print(text)
    sys.exit(1 if any(l == "FAIL" for l, _ in verdict) else 0)


if __name__ == "__main__":
    main()
