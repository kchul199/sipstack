#!/usr/bin/env python3
"""SIP caller and fake agent for the bot interop run (VBG-025), standard
library only. Against vbgw (-bot) on 127.0.0.1:SIG with vbgw-media talking to
a bot engine:
  call 1: 180 then 200, beep and echo through the bot, DTMF 9 -> bridge
          transfer -> the agent answers -> caller RTP reaches the agent,
          caller BYE ends both
  call 2: DTMF # -> the bot hangs up -> vbgw sends BYE
Then it reads the bot engine's session lines (--bot-log) and judges.
Prints PASS/FAIL lines and exits 0 only if all pass."""
import argparse, json, re, socket, struct, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("--sig", type=int, default=5297)
ap.add_argument("--agent", type=int, default=5298)
ap.add_argument("--bot-log", required=True)
ap.add_argument("--transport", default="grpcio")
ap.add_argument("--tls", action="store_true", help="the bot engine served TLS with client certificates (BTL-010)")
a = ap.parse_args()
SIG, AGENT = a.sig, a.agent
results = []

def check(ok, what):
    results.append(ok)
    print("[%s] %s" % ("PASS" if ok else "FAIL", what), flush=True)

def sock(port=0, t=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port)); s.settimeout(t); return s

def sdp(port):
    return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n" % port)

def req(m, cseq, sp, cid, to="", body=""):
    h = ("%s sip:7100@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d%s\r\nMax-Forwards: 70\r\n"
         "From: <sip:1001@x>;tag=f1\r\nTo: <sip:7100@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:c@127.0.0.1:%d>\r\n"
         % (m, SIG, sp, m, cseq, cid, to, cid, cseq, m, sp))
    if body:
        return (h + "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)).encode()
    return (h + "Content-Length: 0\r\n\r\n").encode()

def reply(r, code, extra="", body=""):
    lines = r.split("\r\n")
    keep = [l for l in lines[1:] if l.split(":")[0].lower() in ("via", "from", "call-id", "cseq")]
    to = [l for l in lines if l.lower().startswith("to:")][0]
    if ";tag=" not in to:
        to += ";tag=ag1"
    out = "SIP/2.0 %d X\r\n" % code + "\r\n".join(keep + [to]) + "\r\n" + extra
    return (out + "Content-Length: %d\r\n\r\n%s" % (len(body), body)).encode()

def until(s, pred, n=30):
    for _ in range(n):
        d, ad = s.recvfrom(4000); d = d.decode(errors="replace")
        if pred(d):
            return d, ad
    raise RuntimeError("not received")

def rtp(seq, pt=0, payload=b"\x55" * 160):
    return struct.pack("!BBHII", 0x80, pt, seq, seq * 160, 99) + payload

def dtmf(media, port, code, seq):
    for i in range(3):  # the end packets of one event share its timestamp
        media.sendto(struct.pack("!BBHII", 0x80, 101, seq + i, seq * 160, 99) + bytes([code, 0x8a, 0, 160]), ("127.0.0.1", port))
        time.sleep(0.02)

def count(s, secs, want=None):
    n, end = 0, time.time() + secs
    while time.time() < end:
        try:
            d = s.recv(2000)
            if want is None or d[12:13] == want:
                n += 1
        except socket.timeout:
            break
    return n

def call(cid, sip, media):
    sp = sip.getsockname()[1]
    sip.sendto(req("INVITE", 1, sp, cid, body=sdp(media.getsockname()[1])), ("127.0.0.1", SIG))
    first, _ = until(sip, lambda d: d.startswith("SIP/2.0 180") or d.startswith("SIP/2.0 200") or d.startswith("SIP/2.0 5"))
    check(first.startswith("SIP/2.0 180"), "%s: 180 before 200 (the bot is reached first, D-28): got %s" % (cid, first.split("\r\n")[0]))
    ok, _ = until(sip, lambda d: d.startswith("SIP/2.0 2") or d.startswith("SIP/2.0 5"))
    check(ok.startswith("SIP/2.0 200"), "%s: answered: %s" % (cid, ok.split("\r\n")[0]))
    port = int(re.search(r"m=audio (\d+)", ok.split("\r\n\r\n", 1)[1]).group(1))
    to = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", ok).group(1)
    sip.sendto(req("ACK", 1, sp, cid, to=to), ("127.0.0.1", SIG))
    for i in range(50):
        media.sendto(rtp(i), ("127.0.0.1", port)); time.sleep(0.02)
    back = count(media, 1.0)
    check(back >= 50, "%s: RTP back through the bot (beep + echo): %d" % (cid, back))
    return sp, port, to

try:
    sip, media = sock(), sock(t=0.3)
    sp, port, to = call("interop-1", sip, media)
    agent, amedia = sock(AGENT, 4), sock(t=0.5)
    dtmf(media, port, 9, 100)
    inv, aaddr = until(agent, lambda d: d.startswith("INVITE"))
    check(True, "DTMF 9: the bot asked for a bridge transfer, the agent got " + inv.split("\r\n")[0])
    agent.sendto(reply(inv, 200, "Contact: <sip:agent@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n" % AGENT, sdp(amedia.getsockname()[1])), aaddr)
    until(agent, lambda d: d.startswith("ACK"))
    time.sleep(0.3)
    for i in range(20):
        media.sendto(rtp(200 + i, 0, b"\x33" * 160), ("127.0.0.1", port)); time.sleep(0.02)
    relayed = count(amedia, 1.0, b"\x33")
    check(relayed >= 15, "caller RTP bridged to the agent: %d" % relayed)
    sip.sendto(req("BYE", 2, sp, "interop-1", to=to), ("127.0.0.1", SIG))
    b, ba = until(agent, lambda d: d.startswith("BYE"))
    agent.sendto(reply(b, 200), ba)
    sip2, media2 = sock(), sock(t=0.3)
    sp2, port2, to2 = call("interop-2", sip2, media2)
    dtmf(media2, port2, 11, 100)  # '#'
    bye, ba = until(sip2, lambda d: d.startswith("BYE"))
    check(True, "DTMF #: the bot hung up, vbgw sent BYE")
    sip2.sendto(reply(bye, 200), ba)
except Exception as e:
    check(False, "call flow: %s" % e)
time.sleep(1.5)
rows = []
try:
    rows = [json.loads(l) for l in open(a.bot_log) if l.startswith("{")]
except OSError:
    pass
print("bot engine sessions:", [(r.get("transport"), r.get("end"), r.get("transfer_ok"), r.get("frames_in")) for r in rows])
check(len(rows) == 2 and all(r.get("transport") == a.transport for r in rows), "two sessions at the %s bot engine" % a.transport)
if len(rows) == 2:
    check(rows[0].get("end") == "bridged" and rows[0].get("transfer_ok") is True, "session 1: transfer_result ok, then end(bridged)")
    check(rows[1].get("end") == "bot_hangup", "session 2: end(bot_hangup)")
    check(all(r.get("frames_in", 0) >= 40 for r in rows), "the bot heard the caller (frames in %s)" % [r.get("frames_in") for r in rows])
    if a.transport in ("grpcio", "websockets"):
        check(rows[0].get("start_version") == "0.4" and rows[0].get("start_audio_rate") == 8000, "start decoded by the other implementation: version %s, rate %s" % (rows[0].get("start_version"), rows[0].get("start_audio_rate")))
    if a.tls and a.transport in ("grpcio", "websockets"):
        check(all(r.get("tls") and r.get("client_cert") for r in rows),
              "TLS on both sessions with our client certificate: %s" % [(r.get("tls"), r.get("client_cert")) for r in rows])
n = len(results)
print("\n판정: PASS %d, FAIL %d" % (sum(results), n - sum(results)))
sys.exit(0 if all(results) else 1)
