# vbgw (signalling) + vbgw-media (media) as two processes (M4 S3, D-24):
#   1. echo mode: a call is answered with the media process's address, tone and echo come back
#   2. B2BUA mode: the call is bridged to a fake agent; RTP is relayed, BYE crosses over
import os, re, socket, struct, subprocess, sys, tempfile, time, wave

MEDIA, SIG, AGENT = "127.0.0.1:7071", 5195, 5196

def sock(port=0, t=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port)); s.settimeout(t); return s

def sdp(port):
    return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0 101\r\n"
            "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n" % port)

def req(m, cseq, sp, to="", body="", callid="c1@x"):
    h = ("%s sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d%s\r\nMax-Forwards: 70\r\n"
         "From: <sip:caller@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:caller@127.0.0.1:%d>\r\n"
         % (m, SIG, sp, m, cseq, callid[:2], to, callid, cseq, m, sp))
    if body:
        h += "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
    else:
        h += "Content-Length: 0\r\n\r\n"
    return h.encode()

def reply(r, code, extra="", body="", tag=";tag=ag1"):
    lines = r.split("\r\n")
    keep = [l for l in lines[1:] if l.split(":")[0].lower() in ("via", "from", "call-id", "cseq")]
    to = [l for l in lines if l.lower().startswith("to:")][0]
    if ";tag=" not in to:
        to += tag
    out = "SIP/2.0 %d X\r\n" % code + "\r\n".join(keep + [to]) + "\r\n" + extra
    return (out + "Content-Length: %d\r\n\r\n%s" % (len(body), body)).encode()

def recv_until(s, pred, n=6):
    for _ in range(n):
        d = s.recv(4000).decode()
        if pred(d):
            return d
    raise RuntimeError("not received")

def rtp(seq, payload=b"\x55" * 160, pt=0):
    return struct.pack("!BBHII", 0x80, pt, seq, seq * 160, 99) + payload

def count(s, secs):
    n, end = 0, time.time() + secs
    while time.time() < end:
        try:
            s.recv(2000); n += 1
        except socket.timeout:
            break
    return n

def start(extra):
    return subprocess.Popen(["./vbgw", "-drain", "0", "-listen", "127.0.0.1:%d" % SIG, "-media", MEDIA, "-log", "off"] + extra,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

RECDIR = tempfile.mkdtemp()
med = subprocess.Popen(["./vbgw-media", "-drain", "0", "-listen", MEDIA, "-media-ip", "127.0.0.1", "-rtp-min", "46500", "-rtp-max", "46599", "-tone", "5", "-record-dir", RECDIR],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok = True
procs = [med]
try:
    time.sleep(0.4)
    # ---- 1. echo mode
    sig = start([]); procs.append(sig); time.sleep(0.5)
    sip, media = sock(), sock(t=0.3)
    sp, mp = sip.getsockname()[1], media.getsockname()[1]
    sip.sendto(req("INVITE", 1, sp, body=sdp(mp)), ("127.0.0.1", SIG))
    ok200 = recv_until(sip, lambda d: d.startswith("SIP/2.0 200"))
    body = ok200.split("\r\n\r\n", 1)[1]
    port = int(re.search(r"m=audio (\d+)", body).group(1))
    to = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", ok200).group(1)
    print("echo: 200 OK, media port", port, "(from the media process range)", 46500 <= port <= 46599)
    ok &= 46500 <= port <= 46599
    sip.sendto(req("ACK", 1, sp, to=to), ("127.0.0.1", SIG))
    time.sleep(0.2)
    for i in range(30):
        media.sendto(rtp(i), ("127.0.0.1", port)); time.sleep(0.02)
    got = count(media, 1.0)
    print("echo: RTP packets back", got); ok &= got >= 20
    sip.sendto(req("BYE", 2, sp, to=to), ("127.0.0.1", SIG))
    bye = recv_until(sip, lambda d: "BYE" in d.split("\r\n\r\n")[0] and d.startswith("SIP/2.0"))
    print("echo:", bye.split("\r\n")[0]); ok &= bye.startswith("SIP/2.0 200")
    sig.terminate(); sig.wait(5); procs.remove(sig)

    # ---- 2. B2BUA mode
    agent, amedia = sock(AGENT, 4), sock(t=0.5)
    sig = start(["-agent", "sip:{user}@127.0.0.1:%d" % AGENT, "-record"]); procs.append(sig); time.sleep(0.5)
    sip.sendto(req("INVITE", 1, sp, body=sdp(mp), callid="c2@x"), ("127.0.0.1", SIG))
    binv, aaddr = agent.recvfrom(4000); binv = binv.decode()
    bcid = re.search(r"\r\nCall-ID: ([^\r\n]+)", binv).group(1)
    print("b2b: agent got", binv.split("\r\n")[0], "| new Call-ID:", bcid != "c2@x", "| no caller Via:", "127.0.0.1:%d" % sp not in binv)
    ok &= bcid != "c2@x" and ("127.0.0.1:%d" % sp) not in binv
    print("b2b: agent picked by the called user ({user}):", binv.startswith("INVITE sip:bot@"))
    ok &= binv.startswith("INVITE sip:bot@")
    bfrom = re.search(r"\r\nFrom: ([^\r\n]+)", binv).group(1)
    print("b2b: agent sees the caller's number in From:", "sip:caller@" in bfrom)
    ok &= "sip:caller@" in bfrom
    agent.sendto(reply(binv, 180), aaddr)
    agent.sendto(reply(binv, 200, "Contact: <sip:agent@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n" % AGENT, sdp(amedia.getsockname()[1])), aaddr)
    ack = recv_until(agent, lambda d: d.startswith("ACK"))
    a200 = recv_until(sip, lambda d: d.startswith("SIP/2.0 200"), 8)
    aport = int(re.search(r"m=audio (\d+)", a200.split("\r\n\r\n", 1)[1]).group(1))
    to2 = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", a200).group(1)
    print("b2b: agent ACKed, caller got 200, caller media port", aport)
    sip.sendto(req("ACK", 1, sp, to=to2, callid="c2@x"), ("127.0.0.1", SIG))
    time.sleep(0.3)
    for i in range(10):
        media.sendto(rtp(i, b"\x33" * 160), ("127.0.0.1", aport)); time.sleep(0.02)
    relayed = 0
    end = time.time() + 1
    while time.time() < end:
        try:
            d = amedia.recv(2000)
            if d[12:13] == b"\x33":
                relayed += 1
        except socket.timeout:
            break
    print("b2b: caller RTP relayed to the agent:", relayed); ok &= relayed >= 8
    # hold from the caller: the agent gets a re-INVITE with sendonly; its recvonly comes back (B2B-012)
    hold = sdp(mp).replace("a=sendrecv", "a=sendonly").replace("o=- 1 1", "o=- 1 2")
    sip.sendto(req("INVITE", 3, sp, to=to2, body=hold, callid="c2@x"), ("127.0.0.1", SIG))
    rinv, raddr = agent.recvfrom(4000); rinv = rinv.decode()
    while not rinv.startswith("INVITE"):
        rinv, raddr = agent.recvfrom(4000); rinv = rinv.decode()
    print("b2b hold: agent re-INVITE direction sendonly:", "a=sendonly" in rinv)
    ok &= "a=sendonly" in rinv
    ans = sdp(amedia.getsockname()[1]).replace("a=sendrecv", "a=recvonly").replace("o=- 1 1", "o=- 1 2")
    agent.sendto(reply(rinv, 200, "Contact: <sip:agent@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n" % AGENT, ans), raddr)
    recv_until(agent, lambda d: d.startswith("ACK"))
    h200 = recv_until(sip, lambda d: d.startswith("SIP/2.0 200") and "INVITE" in d.split("CSeq:")[1].split("\r\n")[0], 8)
    print("b2b hold: caller got 200 with recvonly:", "a=recvonly" in h200)
    ok &= "a=recvonly" in h200
    sip.sendto(req("ACK", 3, sp, to=to2, callid="c2@x"), ("127.0.0.1", SIG))
    sip.sendto(req("BYE", 4, sp, to=to2, callid="c2@x"), ("127.0.0.1", SIG))
    bbye, baddr = agent.recvfrom(4000); bbye = bbye.decode()
    while not bbye.startswith("BYE"):
        bbye, baddr = agent.recvfrom(4000); bbye = bbye.decode()
    agent.sendto(reply(bbye, 200), baddr)
    print("b2b: caller BYE reached the agent leg:", bbye.split("\r\n")[0])
    # the bridge was recorded (ANC-013): two channels, the caller's 0x33 frames in channel 1
    time.sleep(0.5)
    files = [f for f in os.listdir(RECDIR) if f.endswith(".wav")]
    loud = 0
    if files:
        with wave.open(os.path.join(RECDIR, files[0])) as w:
            ch, rate, n = w.getnchannels(), w.getframerate(), w.getnframes()
            frames = w.readframes(n)
        loud = sum(1 for i in range(0, len(frames), 4) if abs(struct.unpack("<h", frames[i:i+2])[0]) > 1000)
        print("b2b recording: %s, %d channels, %d Hz, %.2f s, caller samples heard %d" % (files[0], ch, rate, n / rate, loud))
        ok &= ch == 2 and rate == 8000 and loud >= 1200
    else:
        print("b2b recording: no file"); ok = False
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in procs:
        p.terminate()
sys.exit(0 if ok else 1)
