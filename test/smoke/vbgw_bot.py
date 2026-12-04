# vbgw + vbgw-media + test bot engine (M4 S4, VBG):
#   1. WebSocket bot: 180 then 200 (D-28), beep and echo through the bot, DTMF 9 -> the bot asks
#      for a bridge transfer -> agent INVITE -> 200 -> caller RTP reaches the agent; caller BYE ends both
#   2. gRPC bot: same start, DTMF # -> the bot hangs up -> vbgw sends BYE
#   3. each run writes one CDR line with the right cause (CDR-013)
import json, signal, os, re, socket, struct, subprocess, sys, tempfile, time

MEDIA, SIG, AGENT, WS, GRPC = "127.0.0.1:7072", 5197, 5198, "127.0.0.1:8181", "127.0.0.1:9191"

def sock(port=0, t=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port)); s.settimeout(t); return s

def sdp(port):
    return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n" % port)

def req(m, cseq, sp, cid, to="", body=""):
    h = ("%s sip:1588@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d%s\r\nMax-Forwards: 70\r\n"
         "From: <sip:0101234@x>;tag=f1\r\nTo: <sip:1588@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:c@127.0.0.1:%d>\r\n"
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

def until(s, pred, n=20):
    for _ in range(n):
        d, a = s.recvfrom(4000); d = d.decode(errors="replace")
        if pred(d):
            return d, a
    raise RuntimeError("not received")

def rtp(seq, pt=0, payload=b"\x55" * 160):
    return struct.pack("!BBHII", 0x80, pt, seq, seq * 160, 99) + payload

def dtmf(media, port, code, seq):
    for i in range(3):  # the three end packets of one event share its timestamp (RFC 4733 2.5.1.4)
        pkt = struct.pack("!BBHII", 0x80, 101, seq + i, seq * 160, 99) + bytes([code, 0x8a, 0, 160])
        media.sendto(pkt, ("127.0.0.1", port)); time.sleep(0.02)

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

procs, ok = [], True
def start(args, out=subprocess.DEVNULL):
    p = subprocess.Popen(args, stdout=out, stderr=subprocess.DEVNULL, text=True); procs.append(p); return p

def call(cid, media_port_sock, sp, sip):
    sip.sendto(req("INVITE", 1, sp, cid, body=sdp(media_port_sock.getsockname()[1])), ("127.0.0.1", SIG))
    r180, _ = until(sip, lambda d: d.startswith("SIP/2.0 180") or d.startswith("SIP/2.0 200"))
    ok200, _ = until(sip, lambda d: d.startswith("SIP/2.0 200")) if r180.startswith("SIP/2.0 180") else (r180, None)
    port = int(re.search(r"m=audio (\d+)", ok200.split("\r\n\r\n", 1)[1]).group(1))
    to = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", ok200).group(1)
    sip.sendto(req("ACK", 1, sp, cid, to=to), ("127.0.0.1", SIG))
    return r180.startswith("SIP/2.0 180"), port, to

bot = start(["./botengine", "-ws", WS, "-grpc", GRPC, "-token", "t0k", "-mode", "bridge", "-transfer", "sip:agent@127.0.0.1:%d" % AGENT], out=subprocess.PIPE)
try:
    time.sleep(0.3)
    for name, url in (("ws", "ws://%s/v0/session" % WS), ("grpc", "grpc://%s" % GRPC)):
        med = start(["./vbgw-media", "-drain", "0", "-listen", MEDIA, "-media-ip", "127.0.0.1", "-rtp-min", "46600", "-rtp-max", "46699", "-bot", url, "-bot-token", "t0k"])
        time.sleep(0.3)
        cdrdir = tempfile.mkdtemp(prefix="cdr-")
        sig = start(["./vbgw", "-drain", "0", "-listen", "127.0.0.1:%d" % SIG, "-media", MEDIA, "-bot", "-log", "off", "-from-caller", "-cdr-dir", cdrdir])
        time.sleep(0.5)
        sip, media = sock(), sock(t=0.3)
        sp = sip.getsockname()[1]
        rang, port, to = call("bot-%s" % name, media, sp, sip)
        print(name, ": 180 before 200 (bot connected first):", rang); ok &= rang
        for i in range(50):
            media.sendto(rtp(i), ("127.0.0.1", port)); time.sleep(0.02)
        back = count(media, 1.0)
        print(name, ": RTP back through the bot (beep + echo):", back); ok &= back >= 50
        if name == "ws":
            agent, amedia = sock(AGENT, 4), sock(t=0.5)
            dtmf(media, port, 9, 100)
            inv, aaddr = until(agent, lambda d: d.startswith("INVITE"))
            print(name, ": DTMF 9 -> bridge transfer, agent got", inv.split("\r\n")[0])
            agent.sendto(reply(inv, 200, "Contact: <sip:agent@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n" % AGENT, sdp(amedia.getsockname()[1])), aaddr)
            until(agent, lambda d: d.startswith("ACK"))
            time.sleep(0.3)
            for i in range(20):
                media.sendto(rtp(200 + i, 0, b"\x33" * 160), ("127.0.0.1", port)); time.sleep(0.02)
            relayed = count(amedia, 1.0, b"\x33")
            print(name, ": caller RTP bridged to the agent:", relayed); ok &= relayed >= 15
            sip.sendto(req("BYE", 2, sp, "bot-ws", to=to), ("127.0.0.1", SIG))
            b, ba = until(agent, lambda d: d.startswith("BYE"))
            agent.sendto(reply(b, 200), ba)
            agent.close(); amedia.close()
        else:
            dtmf(media, port, 11, 100)  # '#'
            bye, ba = until(sip, lambda d: d.startswith("BYE"))
            print(name, ": DTMF # -> the bot hung up, vbgw sent", bye.split("\r\n")[0])
            sip.sendto(reply(bye, 200), ba)
        time.sleep(0.3)
        sig.terminate(); med.terminate(); sig.wait(5); med.wait(5); procs.remove(sig); procs.remove(med)
        recs = [json.loads(l) for l in open(os.path.join(cdrdir, "cdr.jsonl")) if l.strip()]
        want = {"ws": "caller_bye", "grpc": "bot_hangup"}[name]
        good = len(recs) == 1 and recs[0]["cause"] == want and recs[0]["call_id"] == "bot-%s" % name and "0101234" not in json.dumps(recs)
        if name == "ws":
            good &= (recs[0].get("transfer") or {}).get("kind") == "bridge" and (recs[0].get("transfer") or {}).get("result") == "ok"
        print(name, ": CDR lines", len(recs), "cause", [x["cause"] for x in recs], "media", [x.get("media") for x in recs]); ok &= good
        sip.close(); media.close()
    # SIGINT (no drain) with a call up: the caller still gets BYE and the call
    # its record, cause shutdown (function review F9, service review V15)
    med = start(["./vbgw-media", "-drain", "0", "-listen", MEDIA, "-media-ip", "127.0.0.1", "-rtp-min", "46600", "-rtp-max", "46699", "-bot", "ws://%s/v0/session" % WS, "-bot-token", "t0k"])
    time.sleep(0.3)
    cdrdir = tempfile.mkdtemp(prefix="cdr-")
    sig = start(["./vbgw", "-drain", "0", "-listen", "127.0.0.1:%d" % SIG, "-media", MEDIA, "-bot", "-log", "off", "-from-caller", "-cdr-dir", cdrdir])
    time.sleep(0.5)
    sip, media = sock(), sock(t=0.3)
    sp = sip.getsockname()[1]
    call("bot-int", media, sp, sip)
    time.sleep(0.3)
    sig.send_signal(signal.SIGINT)
    bye, ba = until(sip, lambda d: d.startswith("BYE"))
    sip.sendto(reply(bye, 200), ba)
    sig.wait(10); med.terminate(); med.wait(5); procs.remove(sig); procs.remove(med)
    recs = [json.loads(l) for l in open(os.path.join(cdrdir, "cdr.jsonl")) if l.strip()]
    print("SIGINT with a call up: caller got", bye.split("\r\n")[0], "| CDR", [(x["call_id"], x["cause"]) for x in recs])
    ok &= len(recs) == 1 and recs[0]["call_id"] == "bot-int" and recs[0]["cause"] in ("drain", "shutdown")
    sip.close(); media.close()
    time.sleep(1.2)
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in procs:
        p.terminate()
out = bot.communicate(timeout=5)[0] if bot.poll() is not None or True else ""
ends = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
print("bot engine sessions:", [(e["transport"], e["end"], e.get("transfer_ok"), e["digits"]) for e in ends])
want = [("ws", "bridged", True, 1), ("grpc", "bot_hangup", None, 1), ("ws", "gateway_shutdown", None, 0)]
ok &= [(e["transport"], e["end"], e.get("transfer_ok"), e["digits"]) for e in ends] == want
sys.exit(0 if ok else 1)
