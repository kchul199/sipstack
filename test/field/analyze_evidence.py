#!/usr/bin/env python3
"""실장비 시험 증빙 분석기 (표준 라이브러리만 사용).

입력: tcpdump 로 뜬 pcap 과 echobot 의 로그/통계 파일.
출력: 공유해도 되는 요약. 전화번호, 이름, Call-ID, 실제 IP 주소는 출력하지 않는다.
      주소는 역할(US=이 시험기, PBX=장비, OTHER=그 밖)로만 표시한다.

사용:
  python3 -I analyze_evidence.py --pcap capture.pcap --our-ip A --pbx-ip B \
      [--pbx-media-ip C] --sip-port 5090 --rtp-min 40000 --rtp-max 40099 \
      [--log echobot.log.jsonl] [--stats echobot.stats.jsonl] [--tone 50]
"""
import argparse
import collections
import json
import math
import re
import struct
import sys

# ---------------------------------------------------------------- pcap 읽기


def read_packets(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    classic = {
        b"\xd4\xc3\xb2\xa1": ("<", False),
        b"\xa1\xb2\xc3\xd4": (">", False),
        b"\x4d\x3c\xb2\xa1": ("<", True),
        b"\xa1\xb2\x3c\x4d": (">", True),
    }
    if magic in classic:
        e, nano = classic[magic]
        lt = struct.unpack(e + "I", data[20:24])[0]
        off = 24
        while off + 16 <= len(data):
            sec, sub, incl, _orig = struct.unpack(e + "IIII", data[off:off + 16])
            off += 16
            pkt = data[off:off + incl]
            off += incl
            yield sec + sub / (1e9 if nano else 1e6), lt, pkt
        return
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from read_pcapng(data)
        return
    raise SystemExit("pcap 형식을 알 수 없습니다: " + path)


def read_pcapng(data):
    off = 0
    e = "<"
    ifaces = []
    while off + 12 <= len(data):
        btype = struct.unpack(e + "I", data[off:off + 4])[0]
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":
            bom = data[off + 8:off + 12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        blen = struct.unpack(e + "I", data[off + 4:off + 8])[0]
        if blen < 12:
            return
        body = data[off + 8:off + blen - 4]
        if btype == 1:  # IDB
            lt = struct.unpack(e + "H", body[0:2])[0]
            res = 6
            o = 8
            while o + 4 <= len(body):
                code, ln = struct.unpack(e + "HH", body[o:o + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[o + 4]
                    res = v & 0x7F if not v & 0x80 else 6
                o += 4 + ((ln + 3) & ~3)
            ifaces.append((lt, 10 ** res))
        elif btype == 6 and ifaces:  # EPB
            ifid, hi, lo, cap, _orig = struct.unpack(e + "IIIII", body[0:20])
            lt, div = ifaces[ifid] if ifid < len(ifaces) else ifaces[0]
            yield ((hi << 32) | lo) / div, lt, body[20:20 + cap]
        off += blen


def ip_of(lt, pkt):
    if lt == 1:
        if len(pkt) < 14:
            return None
        et = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        while et in (0x8100, 0x88A8) and len(pkt) >= off + 4:
            et = struct.unpack("!H", pkt[off + 2:off + 4])[0]
            off += 4
        return pkt[off:] if et == 0x0800 else None
    if lt in (0, 108):
        return pkt[4:]
    if lt == 113:
        return pkt[16:] if len(pkt) > 16 and pkt[14:16] == b"\x08\x00" else None
    if lt in (101, 12, 14):
        return pkt
    return None


def udp_of(ip):
    if not ip or len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 15) * 4
    if ip[9] != 17:
        return None
    flags_frag = struct.unpack("!H", ip[6:8])[0]
    frag = flags_frag & 0x1FFF
    total = struct.unpack("!H", ip[2:4])[0]
    src = ".".join(str(b) for b in ip[12:16])
    dst = ".".join(str(b) for b in ip[16:20])
    u = ip[ihl:total]
    if len(u) < 8:
        return None
    sport, dport, ulen = struct.unpack("!HHH", u[0:6])
    return {"src": src, "dst": dst, "sport": sport, "dport": dport,
            "payload": u[8:ulen], "frag": frag != 0 or bool(flags_frag & 0x2000)}


# ---------------------------------------------------------------- SIP / SDP

COMPACT = {"i": "call-id", "k": "supported", "c": "content-type", "l": "content-length",
           "v": "via", "m": "contact", "f": "from", "t": "to"}
SIP_START = re.compile(rb"^(SIP/2\.0 \d{3}|[A-Z]+ \S+ SIP/2\.0)")


def parse_sip(payload):
    if not SIP_START.match(payload):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    hdr = {}
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k = k.strip().lower()
        k = COMPACT.get(k, k)
        hdr.setdefault(k, []).append(v.strip())
    return {"line": lines[0], "hdr": hdr, "body": body.decode("latin-1")}


def parse_sdp(text):
    s = {"c": None, "m": [], "ptime": None, "dir": None, "rtpmap": {}}
    for ln in text.replace("\r", "").split("\n"):
        if ln.startswith("c=") and s["c"] is None:
            p = ln[2:].split()
            if len(p) >= 3:
                s["c"] = p[2]
        elif ln.startswith("m="):
            p = ln[2:].split()
            if p and p[0] == "audio" and len(p) >= 4:
                s["m"].append((int(p[1]), p[2], p[3:]))
        elif ln.startswith("a=rtpmap:"):
            n, _, enc = ln[9:].partition(" ")
            if n.isdigit():
                s["rtpmap"][int(n)] = enc
        elif ln.startswith("a=ptime:"):
            s["ptime"] = ln[8:].strip()
        elif ln in ("a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"):
            s["dir"] = ln[2:]
    return s


# ---------------------------------------------------------------- G.711 / DTMF


def ulaw_dec(b):
    b = ~b & 0xFF
    t = ((b & 0x0F) << 3) + 0x84
    t <<= (b & 0x70) >> 4
    return (0x84 - t) if b & 0x80 else (t - 0x84)


def alaw_dec(b):
    b ^= 0x55
    t = (b & 0x0F) << 4
    seg = (b & 0x70) >> 4
    if seg == 0:
        t += 8
    elif seg == 1:
        t += 0x108
    else:
        t += 0x108
        t <<= seg - 1
    return t if b & 0x80 else -t


def goertzel_ratio(samples, freq, rate=8000):
    n = len(samples)
    if n == 0:
        return 0.0
    k = 2 * math.cos(2 * math.pi * freq / rate)
    s1 = s2 = 0.0
    for x in samples:
        s0 = x + k * s1 - s2
        s2, s1 = s1, s0
    power = s1 * s1 + s2 * s2 - k * s1 * s2
    energy = sum(x * x for x in samples)
    return 0.0 if energy == 0 else min(1.0, 2 * power / (n * energy))


DIGITS = "0123456789*#ABCD"

# ---------------------------------------------------------------- 분석


class Ctx:
    pass


def role_of(ctx, ip):
    if ip == ctx.our:
        return "US"
    if ip in ctx.pbx:
        return "PBX"
    return "OTHER"


def hdr1(m, name):
    v = m["hdr"].get(name)
    return v[0] if v else None


def analyze(args):
    ctx = Ctx()
    ctx.our = args.our_ip
    ctx.pbx = {args.pbx_ip} | ({args.pbx_media_ip} if args.pbx_media_ip else set())
    sip_msgs = []
    rtp = collections.defaultdict(list)    # (sdir, ddir, sport, dport) -> [(t, pkt)]
    rtcp = collections.Counter()
    other_udp_srcs = collections.Counter()
    frag_dropped = 0
    t0 = None
    total = 0
    for ts, lt, pkt in read_packets(args.pcap):
        u = udp_of(ip_of(lt, pkt))
        if not u:
            continue
        total += 1
        if t0 is None:
            t0 = ts
        sr, dr = role_of(ctx, u["src"]), role_of(ctx, u["dst"])
        if "US" not in (sr, dr):
            continue
        if args.sip_port in (u["sport"], u["dport"]):
            if u["frag"]:
                frag_dropped += 1
                continue
            m = parse_sip(u["payload"])
            if m:
                m.update(t=ts - t0, dir=sr + "→" + dr, src=sr)
                sip_msgs.append(m)
            continue
        p = u["payload"]
        in_rng = (args.rtp_min <= u["dport"] <= args.rtp_max) or (args.rtp_min <= u["sport"] <= args.rtp_max)
        if in_rng and len(p) >= 12 and p[0] >> 6 == 2:
            if 200 <= p[1] <= 204:
                rtcp[sr + "→" + dr] += 1
            else:
                rtp[(sr, dr, u["sport"], u["dport"])].append((ts - t0, p))
        elif sr == "OTHER" or dr == "OTHER":
            other_udp_srcs[sr + "→" + dr] += 1

    out = []
    verdict = []

    def P(s=""):
        out.append(s)

    def V(level, text):
        verdict.append((level, text))

    # ---- SIP
    calls = {}
    for m in sip_msgs:
        cid = hdr1(m, "call-id") or "?"
        calls.setdefault(cid, len(calls) + 1)
        m["call"] = calls[cid]
    P("== 1. SIP 흐름 (상대 방향 PBX→US 는 장비가 보낸 것) ==")
    P("호 수(Call-ID 종류): %d, SIP 메시지 %d개%s" % (
        len(calls), len(sip_msgs), (", 단편화로 건너뜀 %d개" % frag_dropped) if frag_dropped else ""))
    agents = {}
    sdps = []   # (t, dir, call, parsed)
    for m in sip_msgs:
        cs = hdr1(m, "cseq") or ""
        extra = []
        for h in ("supported", "require", "session-expires", "min-se"):
            v = hdr1(m, h)
            if v:
                extra.append("%s: %s" % (h.title() if h != "min-se" else "Min-SE", v))
        if m["line"].startswith(("INVITE", "UPDATE")) or (m["line"].startswith("SIP/2.0 2") and "INVITE" in cs):
            v = hdr1(m, "allow")
            if v:
                extra.append("Allow: " + v)
        ua = hdr1(m, "user-agent") or hdr1(m, "server")
        if ua:
            agents.setdefault(m["src"], ua)
        sd = ""
        if m["body"].strip().startswith("v=") or "application/sdp" in (hdr1(m, "content-type") or ""):
            s = parse_sdp(m["body"])
            sdps.append((m["t"], m["dir"], m["call"], s))
            mm = s["m"][0] if s["m"] else None
            sd = " | SDP c=%s m=%s%s ptime=%s %s" % (
                role_of(ctx, s["c"]) if s["c"] else "-",
                ("%s %s" % (mm[1], " ".join(mm[2]))) if mm else "-",
                "", s["ptime"] or "-", s["dir"] or "-")
        line = m["line"]
        if line.startswith(("INVITE ", "ACK ", "BYE ", "CANCEL ", "UPDATE ", "PRACK ", "OPTIONS ", "REGISTER ", "INFO ")):
            line = line.split(" ")[0]
        P("%8.3f  #%d %-8s %-24s %s%s" % (m["t"], m["call"], m["dir"], line,
                                           ("; ".join(extra)), sd))
    for r, a in agents.items():
        P("장비 식별(%s): %s" % (r, a))

    # ---- 호 설정 판정
    firstline = [m["line"] for m in sip_msgs]
    first_inv = next((m for m in sip_msgs if m["line"].startswith("INVITE")), None)
    outbound = first_inv is not None and first_inv["src"] == "US"  # M4 S2-07: echobot 이 거는 호 (-call)
    caller, callee = ("US", "PBX") if outbound else ("PBX", "US")
    has_inv = any(m["line"].startswith("INVITE") and m["src"] == caller for m in sip_msgs)
    ok200 = any(m["line"].startswith("SIP/2.0 200") and "INVITE" in (hdr1(m, "cseq") or "") and m["src"] == callee for m in sip_msgs)
    ack = any(m["line"].startswith("ACK") and m["src"] == caller for m in sip_msgs)
    bye = [m for m in sip_msgs if m["line"].startswith("BYE")]
    bye200 = any(m["line"].startswith("SIP/2.0 200") and "BYE" in (hdr1(m, "cseq") or "") for m in sip_msgs)
    errs = [m["line"] for m in sip_msgs if re.match(r"SIP/2\.0 [3-6]\d\d", m["line"])]
    if outbound:
        V("PASS" if has_inv else "FAIL", "우리가 건 INVITE 송신 (발신 호)")
        V("PASS" if ok200 else "FAIL", "장비의 INVITE 200 OK 수신")
        V("PASS" if ack else "FAIL", "우리 ACK 송신")
    else:
        V("PASS" if has_inv else "FAIL", "장비의 INVITE 수신")
        V("PASS" if ok200 else "FAIL", "우리 쪽 INVITE 200 OK 송신")
        V("PASS" if ack else "FAIL", "장비의 ACK 수신 (200 재전송 없이 확정)")
    inv200 = [m for m in sip_msgs if m["line"].startswith("SIP/2.0 200") and "INVITE" in (hdr1(m, "cseq") or "") and m["src"] == callee]
    if len(inv200) > 1:
        # re-INVITE 의 200 도 있으므로 Call-ID/CSeq 로 재전송만 센다
        seen = collections.Counter((m["call"], hdr1(m, "cseq")) for m in inv200)
        rtxs = sum(v - 1 for v in seen.values())
        V("PASS" if rtxs == 0 else "CHECK", "200 OK 재전송 %d회 (ACK 가 늦거나 유실된 징후)" % rtxs)
    if bye:
        who = bye[0]["src"]
        V("PASS" if bye200 else "FAIL", "BYE(%s 가 먼저 보냄) 와 200 OK 확인" % who)
    else:
        V("CHECK", "BYE 없음 — 통화를 끊기 전에 캡처를 멈췄거나 아직 통화 중")
    V("PASS" if not errs else "CHECK", "3xx~6xx 응답: " + (", ".join(sorted(set(errs))) if errs else "없음"))

    # ---- SDP 협상
    P()
    P("== 2. 협상 결과 ==")
    pbx_sdp = None
    our_sdp = None
    pbx_sdp_ports = set()  # every call's PBX m= port: a capture can hold several calls
    for t, d, c, s in sdps:
        if d.startswith("PBX") and s and s["m"]:
            pbx_sdp_ports.add(s["m"][0][0])
        if d.startswith("PBX") and pbx_sdp is None:
            pbx_sdp = s
        if d.startswith("US") and our_sdp is None:
            our_sdp = s
    dtmf_pts = set()
    for s in (pbx_sdp, our_sdp):
        if s:
            for pt, enc in s["rtpmap"].items():
                if enc.lower().startswith("telephone-event"):
                    dtmf_pts.add(pt)
    for name, s in (("장비 SDP", pbx_sdp), ("우리 SDP", our_sdp)):
        if s and s["m"]:
            mm = s["m"][0]
            names = ", ".join("%s=%s" % (p, s["rtpmap"].get(int(p), "static")) for p in mm[2] if p.isdigit())
            P("%s: 주소=%s 포트 있음 proto=%s 코덱 [%s] ptime=%s %s" % (
                name, role_of(ctx, s["c"]) if s["c"] else "-", mm[1], names, s["ptime"] or "미지정", s["dir"] or "미지정"))
    if our_sdp and our_sdp["m"]:
        chosen = [p for p in our_sdp["m"][0][2] if p.isdigit() and int(p) not in dtmf_pts]
        V("PASS" if chosen and chosen[0] in ("0", "8") else "CHECK",
          "협상된 코덱: " + (",".join(chosen) if chosen else "없음") + " (0=PCMU, 8=PCMA)")
    else:
        V("FAIL", "우리 SDP 응답 없음")

    # ---- RTP
    P()
    P("== 3. RTP ==")
    flows = {}
    for key, pk in rtp.items():
        sdir, ddir, sport, dport = key
        seqs = []
        pts = collections.Counter()
        ssrcs = set()
        for t, p in pk:
            seqs.append(struct.unpack("!H", p[2:4])[0])
            pts[p[1] & 0x7F] += 1
            ssrcs.add(struct.unpack("!I", p[8:12])[0])
        uniq = set()
        dup = 0
        for s in seqs:
            if s in uniq:
                dup += 1
            uniq.add(s)
        # Loss is counted per SSRC, and a sequence jump within 2 s after an
        # in-dialog INVITE (hold, resume, codec change) is a media transition, not
        # loss: Asterisk keeps counting sequence numbers while it does not send
        # during hold, and switches SSRC for music on hold.
        changes = [m["t"] for m in sip_msgs if m["line"].startswith("INVITE")][1:]
        last = {}
        lost = expected = transit = 0
        reorder = 0
        for t, p in pk:
            sq = struct.unpack("!H", p[2:4])[0]
            ss = struct.unpack("!I", p[8:12])[0]
            if ss not in last:
                last[ss] = sq
                expected += 1
                continue
            d = (sq - last[ss]) % 65536
            if d == 0:
                continue  # duplicate, counted above
            if d > 32768:
                reorder += 1
                continue
            if d > 1 and any(0 <= t - c <= 2.0 for c in changes):
                transit += d - 1
            else:
                lost += d - 1
                expected += d - 1
            expected += 1
            last[ss] = sq
        times = [t for t, _ in pk]
        gaps = [b - a for a, b in zip(times, times[1:])]
        dur = (times[-1] - times[0]) if len(times) > 1 else 0
        tss = []
        for _t, p in pk:
            tss.append(struct.unpack("!I", p[4:8])[0])
        audio_ts = [tss[i] for i, (_t, p) in enumerate(pk) if (p[1] & 0x7F) in (0, 8)]
        steps = [b - a for a, b in zip(audio_ts, audio_ts[1:]) if 0 < b - a < 2000]
        step = collections.Counter(steps).most_common(1)[0][0] if steps else None
        flows[key] = {"n": len(pk), "pts": pts, "ssrc": len(ssrcs), "dup": dup, "reorder": reorder,
                      "lost": lost, "expected": expected, "dur": dur, "transit": transit,
                      "maxgap": max(gaps) if gaps else 0, "avg": (sum(gaps) / len(gaps)) if gaps else 0,
                      "ptime_ms": (step / 8.0) if step else None, "pk": pk, "t0": times[0], "t1": times[-1]}
        P("%s 포트 %d→%d: 패킷 %d, 시간 %.1fs, PT %s, SSRC %d, 손실 %d/%d%s, 중복 %d, 순서뒤바뀜 %d, 평균간격 %.1fms, 최대공백 %.0fms, ptime %s" % (
            sdir + "→" + ddir, sport, dport, len(pk), dur,
            dict(pts), len(ssrcs), lost, expected, (" (hold 등 전환 구간 번호 건너뜀 %d 제외)" % transit) if transit else "", dup, reorder, flows[key]["avg"] * 1000,
            flows[key]["maxgap"] * 1000, ("%.0fms" % flows[key]["ptime_ms"]) if flows[key]["ptime_ms"] else "?"))
    P("RTCP 패킷: " + (", ".join("%s %d" % (k, v) for k, v in rtcp.items()) if rtcp else "없음"))
    if other_udp_srcs:
        P("그 밖의 주소와 주고받은 UDP: " + ", ".join("%s %d" % (k, v) for k, v in other_udp_srcs.items()))

    rin = [(k, v) for k, v in flows.items() if k[0] == "PBX" and k[1] == "US"]
    rout = [(k, v) for k, v in flows.items() if k[0] == "US" and k[1] == "PBX"]
    rin.sort(key=lambda kv: -kv[1]["n"])
    rout.sort(key=lambda kv: -kv[1]["n"])
    V("PASS" if rin else "FAIL", "장비→우리 RTP 수신")
    V("PASS" if rout else "FAIL", "우리→장비 RTP 송신")
    if rin and rout:
        fi, fo = rin[0][1], rout[0][1]
        for lab, f in (("수신", fi), ("송신", fo)):
            if f["ptime_ms"]:
                V("PASS" if abs(f["ptime_ms"] - 20) < 1 else "CHECK", "%s ptime %.0fms (우리 송신은 20ms 고정, 수신은 30ms 등도 허용)" % (lab, f["ptime_ms"]))
            ratio = f["lost"] / f["expected"] if f["expected"] else 0
            V("PASS" if ratio < 0.01 else "CHECK", "%s 손실 %.2f%%" % (lab, ratio * 100))
        # 항목 4: 장비 RTP 소스 주소가 SDP 와 같은가
        if pbx_sdp and pbx_sdp["m"] and pbx_sdp["c"]:
            sdp_ip_role = role_of(ctx, pbx_sdp["c"])
            sdp_port = pbx_sdp["m"][0][0]
            (sk, _v) = rin[0]
            same_port = (sk[2] == sdp_port) or (sk[2] in pbx_sdp_ports)
            V("PASS" if sdp_ip_role == "PBX" and same_port else "CHECK",
              "장비 RTP 소스가 SDP 광고(주소 역할 %s, 포트 %s)와 일치: %s  [요구사항 10.4-4, REL-007]" % (
                  sdp_ip_role, "같음" if same_port else "다름", "예" if sdp_ip_role == "PBX" and same_port else "아니오"))

        def frames(f, pt):
            """(도착시각, 페이로드) 목록. 같은 순서 번호의 중복은 한 번만 센다."""
            seen = set()
            lst = []
            for t, p in f["pk"]:
                if (p[1] & 0x7F) != pt:
                    continue
                s = struct.unpack("!H", p[2:4])[0]
                if s in seen:
                    continue
                seen.add(s)
                lst.append((t, p[12:]))
            return lst

        silent = lambda b: len(set(b)) == 1
        main_pt = fo["pts"].most_common(1)[0][0]
        dec = ulaw_dec if main_pt == 0 else alaw_dec
        inf = frames(fi, main_pt)
        outf = frames(fo, main_pt)

        # 톤: 송신 앞부분의 무음이 아닌 프레임 중 440Hz 가 지배적인 프레임 수
        tone_n = args.tone
        if tone_n > 0:
            head = [b for _t, b in outf[:tone_n * 2] if not silent(b)]
            hits = sum(1 for b in head if goertzel_ratio([dec(x) for x in b], 440) > 0.8)
            V("PASS" if hits >= 0.8 * tone_n else "CHECK",
              "송신 앞부분에서 440Hz 톤 프레임 %d개 확인 (기대 %d개 이상, 프레임당 에너지 비율 0.8 초과 기준)" % (hits, int(0.8 * tone_n)))

        # 에코: 톤 이후 송신 프레임이 그보다 앞서 받은 프레임과 바이트 단위로 같은가
        by_payload = {}
        for t, b in inf:
            if not silent(b):
                by_payload.setdefault(b, []).append(t)
        cmp_n = hit = 0
        lat = []
        for t, b in outf[tone_n:]:
            if silent(b):
                continue
            cmp_n += 1
            cand = [t - ti for ti in by_payload.get(b, []) if 0 <= t - ti <= 2.0]
            if cand:
                hit += 1
                lat.append(min(cand))
        if cmp_n:
            med = sorted(lat)[len(lat) // 2] * 1000 if lat else 0
            P("에코 대조: 톤 이후 무음 아닌 송신 프레임 %d개 중 %d개가 2초 안에 받은 프레임과 바이트 단위로 같음 (중앙 지연 %.0fms)" % (cmp_n, hit, med))
            V("PASS" if hit / cmp_n > 0.8 else "CHECK",
              "에코 일치율 %.0f%% (%d/%d), 중앙 지연 %.0fms — 사람이 듣는 확인과 별도의 객관 증거" % (100.0 * hit / cmp_n, hit, cmp_n, med))
        else:
            P("에코 대조: 톤 이후 무음 아닌 프레임이 없음(상대가 무음만 보냈거나 통화가 짧음)")
            V("CHECK", "에코 대조 불가: 시험 중 말을 하거나 소리를 내야 한다")

        # DTMF
        def events(f):
            seq = []
            last_ts = None
            for _t, p in f["pk"]:
                if (p[1] & 0x7F) in dtmf_pts and len(p) >= 16:
                    ts = struct.unpack("!I", p[4:8])[0]
                    if ts != last_ts:
                        seq.append(DIGITS[p[12]] if p[12] < 16 else "?")
                        last_ts = ts
            return "".join(seq)
        di, do = events(fi), events(fo)
        P("DTMF(RFC 4733) 이벤트 수신: %s / 송신: %s" % (" ".join(di) or "없음", " ".join(do) or "없음"))
        if di:
            V("PASS" if di == do else "CHECK", "DTMF 되돌림 (수신 %d개, 송신 %d개, 순서 %s)" % (len(di), len(do), "같음" if di == do else "다름"))
        else:
            V("CHECK", "DTMF 를 보내지 않았음 — 시험 시나리오 3단계 확인")

        # hold 공백
        big = [(a, b) for a, b in zip([t for t, _ in fo["pk"]], [t for t, _ in fo["pk"]][1:]) if b - a > 1.0]
        bigin = [(a, b) for a, b in zip([t for t, _ in fi["pk"]], [t for t, _ in fi["pk"]][1:]) if b - a > 1.0]
        if big or bigin:
            P("1초 넘는 RTP 공백: 송신 %s / 수신 %s (hold 구간이면 정상)" % (
                ", ".join("%.1f~%.1fs" % x for x in big) or "없음", ", ".join("%.1f~%.1fs" % x for x in bigin) or "없음"))

    # ---- 호 중 요청 (hold, 갱신)
    P()
    P("== 4. 호 중 요청 (hold, Session Timer 갱신, 종료) ==")
    est_t = None
    for m in sip_msgs:
        if m["line"].startswith("ACK"):
            est_t = m["t"]
            break
    mid = [m for m in sip_msgs if est_t is not None and m["t"] > est_t and
           m["line"].split(" ")[0] in ("INVITE", "UPDATE", "BYE", "INFO", "OPTIONS", "PRACK", "REFER", "NOTIFY")]
    for m in mid:
        s = parse_sdp(m["body"]) if m["body"].strip().startswith("v=") else None
        P("%8.3f  %-8s %-7s Session-Expires=%s Min-SE=%s %s" % (
            m["t"], m["dir"], m["line"].split(" ")[0], hdr1(m, "session-expires") or "-",
            hdr1(m, "min-se") or "-", ("SDP " + (s["dir"] or "-")) if s else ""))
    refresh = [m for m in mid if m["line"].split(" ")[0] in ("INVITE", "UPDATE") and
               (hdr1(m, "session-expires") or not m["body"].strip())]
    refresh_pbx = [m for m in refresh if m["src"] == "PBX"]
    refresh_us = [m for m in refresh if m["src"] == "US"]
    holds = [m for m in mid if m["body"].strip().startswith("v=") and parse_sdp(m["body"])["dir"] in ("sendonly", "inactive")]
    if holds:
        V("PASS", "hold re-INVITE 관측 %d건 (OAN-009)" % len(holds))
    else:
        V("CHECK", "hold re-INVITE 없음 — 시나리오 4단계를 하지 않았거나 장비가 hold 시 re-INVITE 를 보내지 않음")
    sess = any(hdr1(m, "session-expires") for m in sip_msgs if m["line"].startswith(("INVITE", "SIP/2.0 200", "UPDATE")))
    if sess:
        V("PASS" if refresh else "CHECK", "Session-Expires 협상됨, 호 중 갱신 요청: 장비 %d건, 우리 %d건 (통화를 협상 간격의 절반 이상 유지해야 관측됨)" % (len(refresh_pbx), len(refresh_us)))
    else:
        V("CHECK", "Session-Expires 가 오가지 않음 (장비가 타이머를 쓰지 않거나 우리 -session-expires 0)")

    calls_with_refer = sorted({m["call"] for m in sip_msgs if m["line"].startswith("REFER") and m["src"] == "US"})
    for cid in calls_with_refer:  # M4 RFR-022: *9 로 상담사 1002 에 넘김, 호마다 판정
        cm = [m for m in sip_msgs if m["call"] == cid]
        t0 = [m["t"] for m in cm if m["line"].startswith("REFER")][0]
        acc = any(m["line"].startswith("SIP/2.0 202") and m["src"] == "PBX" for m in cm)
        frags = []
        for m in cm:
            if m["line"].startswith("NOTIFY") and m["src"] == "PBX":
                first = m["body"].strip().splitlines()[0] if m["body"].strip() else ""
                frags.append(first.split(" ")[1] if first.startswith("SIP/2.0 ") and len(first.split(" ")) > 1 else "?")
        bye_us = any(m["line"].startswith("BYE") and m["src"] == "US" and m["t"] > t0 for m in cm)
        bye_pbx = [m["t"] - t0 for m in cm if m["line"].startswith("BYE") and m["src"] == "PBX" and m["t"] > t0]
        final = [f for f in frags if f[:1] in "23456"]
        ok = acc and bool(final) and ((final[-1].startswith("2") and bye_us) or (not final[-1].startswith("2") and not bye_us))
        V("PASS" if ok else "CHECK", "REFER 전환(호 #%d): 202 %s, NOTIFY sipfrag %s, 우리 BYE %s%s (성공이면 우리가 BYE, 실패면 우리는 호 유지)" % (
            cid, "있음" if acc else "없음", " ".join(frags) or "없음", "있음" if bye_us else "없음",
            (", 장비 BYE +%.1fs" % bye_pbx[0]) if bye_pbx else ""))

    # ---- 로그와 통계
    P()
    P("== 5. echobot 로그와 통계 ==")
    if args.log:
        lv = collections.Counter()
        msgs = collections.Counter()
        try:
            for ln in open(args.log, encoding="utf-8", errors="replace"):
                try:
                    j = json.loads(ln)
                except ValueError:
                    continue
                lv[j.get("level", "?")] += 1
                if j.get("level") in ("WARN", "ERROR"):
                    msgs[(j.get("level"), (j.get("msg") or "").split("\r\n")[0][:140])] += 1
            P("로그 줄 수: " + ", ".join("%s %d" % kv for kv in sorted(lv.items())))
            for (l, mtxt), c in msgs.most_common(15):
                P("  %s x%d: %s" % (l, c, mtxt))
            V("PASS" if not msgs else "CHECK", "로그의 WARN/ERROR %d건" % sum(msgs.values()))
        except OSError as e:
            P("로그를 읽지 못함: %s" % e)
    if args.stats:
        last = None
        try:
            for ln in open(args.stats, encoding="utf-8", errors="replace"):
                try:
                    last = json.loads(ln)
                except ValueError:
                    pass
        except OSError:
            pass
        if last:
            keys = ["answered", "rejected", "no_ports", "rtx", "acks", "ack_unmatched", "ack_timeouts",
                    "parse_err", "unrouted", "unidentified", "limited", "rate_limited", "panics", "strays", "dialogs", "goroutines"]
            P("마지막 통계: " + ", ".join("%s=%s" % (k, last[k]) for k in keys if k in last))
            bad = {k: last[k] for k in ("parse_err", "panics", "ack_timeouts", "ack_unmatched", "no_ports") if last.get(k)}
            V("PASS" if not bad else "CHECK", "통계 이상 카운터: " + (str(bad) if bad else "없음"))
            if last.get("tx_dropped"):
                P("송신 큐가 거절한 프레임 %d개 (톤 판정이 CHECK 이면 원인 후보: 통화 시작 때 수신이 몰려 톤 프레임이 큐를 넘침)" % last["tx_dropped"])
            if "out_invites" in last and last.get("out_invites"):  # M4 RSV-022: 이름으로 건 호와 다음 서버 넘김
                oi, oa, of, fo, dq = (last.get(k, 0) for k in ("out_invites", "out_answered", "out_failed", "out_failover", "dns_queries"))
                V("PASS" if oa > 0 and fo > 0 and dq > 0 else "CHECK",
                  "이름으로 건 호: 시작 %d, 응답 %d, 실패 %d, 다음 서버로 넘김 %d, DNS 질의 %d (RSV-022: 응답·넘김·질의가 모두 1 이상)" % (oi, oa, of, fo, dq))
            if "caller_pai" in last and (last.get("answered") or not last.get("out_invites")):  # 받은 호가 있을 때만  # M4 PAI-007: 번호는 남기지 않고 출처만 센다
                cp, cf, ig = last.get("caller_pai", 0), last.get("caller_from", 0), last.get("pai_ignored", 0)
                V("PASS" if cp > 0 else "CHECK", "발신번호 출처: PAI %d호, From %d호, 무시한 PAI %d건 (PAI-007, 장비가 PAI 를 보내고 상대가 -trusted-peers 안이면 PAI)" % (cp, cf, ig))
        else:
            P("통계 줄 없음")

    P()
    P("== 6. 자동 판정 ==")
    for lv, t in verdict:
        P("[%s] %s" % (lv, t))
    P()
    P("PASS=자동 확인됨, CHECK=사람이 원인을 보고 판단, FAIL=시험 불성립. 사람 청취 확인(소리가 들리는가)은 증빙 양식에서 따로 적는다.")
    return "\n".join(out), verdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--our-ip", required=True)
    ap.add_argument("--pbx-ip", required=True)
    ap.add_argument("--pbx-media-ip", default="")
    ap.add_argument("--sip-port", type=int, required=True)
    ap.add_argument("--rtp-min", type=int, required=True)
    ap.add_argument("--rtp-max", type=int, required=True)
    ap.add_argument("--log")
    ap.add_argument("--stats")
    ap.add_argument("--tone", type=int, default=50)
    a = ap.parse_args()
    text, verdict = analyze(a)
    print(text)
    sys.exit(1 if any(l == "FAIL" for l, _ in verdict) else 0)


if __name__ == "__main__":
    main()
