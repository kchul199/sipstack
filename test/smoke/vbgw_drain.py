# vbgw admin and graceful stop (M4 S5, HAA-001..005):
#   /healthz /readyz /metrics answer; /readyz says overloaded at 90 % of -max-calls;
#   on SIGTERM /readyz says draining, new INVITE and OPTIONS get 503, the call in
#   progress keeps its echo; at the soft time it hears the farewell and gets a BYE with
#   Reason; vbgw then exits. A bot call: the bot hears shutdown and hangs up by itself.
#   In bot mode /readyz says no bot engine until the bot engine accepts TCP.
import re, signal, socket, struct, subprocess, sys, time, urllib.request, urllib.error

SIG, M, ADM = 5198, "127.0.0.1:7076", "127.0.0.1:9198"

def sock(t=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); s.settimeout(t); return s

def sdp(port):
    return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n" % port)

def req(m, cseq, sp, cid, to="", body=""):
    h = ("%s sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d%s\r\nMax-Forwards: 70\r\n"
         "From: <sip:c@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:c@127.0.0.1:%d>\r\n"
         % (m, SIG, sp, m, cseq, cid, to, cid, cseq, m, sp))
    if body:
        return (h + "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)).encode()
    return (h + "Content-Length: 0\r\n\r\n").encode()

def until(s, pred, n=20):
    for _ in range(n):
        d = s.recv(4000).decode(errors="replace")
        if pred(d):
            return d
    raise RuntimeError("not received")

def final(s):
    return until(s, lambda d: re.match(r"SIP/2.0 [2-6]", d) is not None)

def rtp(seq):
    return struct.pack("!BBHII", 0x80, 0, seq, seq * 160, 99) + b"\x55" * 160

def echo(media, port):
    for i in range(15):
        media.sendto(rtp(i), ("127.0.0.1", port)); time.sleep(0.02)
    n, end = 0, time.time() + 0.6
    while time.time() < end:
        try:
            media.recv(2000); n += 1
        except socket.timeout:
            break
    return n

def call(cid):
    sip, media = sock(), sock(0.3)
    sp = sip.getsockname()[1]
    sip.sendto(req("INVITE", 1, sp, cid, body=sdp(media.getsockname()[1])), ("127.0.0.1", SIG))
    ok = until(sip, lambda d: d.startswith("SIP/2.0 200"))
    port = int(re.search(r"m=audio (\d+)", ok.split("\r\n\r\n", 1)[1]).group(1))
    to = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", ok).group(1)
    sip.sendto(req("ACK", 1, sp, cid, to=to), ("127.0.0.1", SIG))
    return sip, media, port, to, cid

def get(path):
    try:
        with urllib.request.urlopen("http://%s%s" % (ADM, path), timeout=2) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

ok = True
med = subprocess.Popen(["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-rtp-min", "46700", "-rtp-max", "46749", "-tone", "0"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.4)
gw = subprocess.Popen(["./vbgw", "-listen", "127.0.0.1:%d" % SIG, "-media", M, "-log", "off", "-admin", ADM, "-max-calls", "2", "-drain", "3s"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
try:
    time.sleep(1.0)
    h, r = get("/healthz"), get("/readyz")
    print("healthz", h[0], "| readyz", r[0]); ok &= h[0] == 200 and r[0] == 200
    a = call("dr-1")
    b = call("dr-2")
    r = get("/readyz")
    print("two calls of max 2: readyz", r[0], r[1].strip()); ok &= r[0] == 503 and "overloaded" in r[1]
    m = get("/metrics")[1]
    legs = re.search(r"^vbgw_calls (\d+)", m, re.M)
    print("metrics: vbgw_calls", legs and legs.group(1), "| media_up", "vbgw_media_up 1" in m); ok &= bool(legs) and legs.group(1) == "2" and "vbgw_media_up 1" in m
    sip, _, _, to, cid = b
    sip.sendto(req("BYE", 2, sip.getsockname()[1], cid, to=to), ("127.0.0.1", SIG))
    final(sip)
    time.sleep(0.3)
    r = get("/readyz")
    print("one call left: readyz", r[0]); ok &= r[0] == 200
    gw.send_signal(signal.SIGTERM)
    t_sig = time.time()
    time.sleep(0.4)
    r = get("/readyz")
    print("after SIGTERM: readyz", r[0], r[1].strip()); ok &= r[0] == 503 and "draining" in r[1]
    s = sock(); sp = s.getsockname()[1]
    s.sendto(req("INVITE", 1, sp, "dr-new", body=sdp(40000)), ("127.0.0.1", SIG))
    inv = final(s).split("\r\n", 1)[0]
    s.sendto(req("OPTIONS", 1, sp, "dr-opt"), ("127.0.0.1", SIG))
    opt = final(s).split("\r\n", 1)[0]
    print("new INVITE:", inv, "| OPTIONS:", opt); ok &= inv.startswith("SIP/2.0 503") and opt.startswith("SIP/2.0 503")
    n = echo(a[1], a[2])
    print("the call in progress still echoes:", n); ok &= n >= 10
    # at the soft time (= hard 3 s here) the farewell plays, then BYE with Reason
    loud, bye = 0, None
    a[0].settimeout(0.02); a[1].settimeout(0.02)
    while time.time() - t_sig < 8 and bye is None:
        try:
            d = a[1].recv(2000)
            if time.time() - t_sig > 2.9 and len(d) > 12 and d[12] not in (0xff, 0x7f):
                loud += 1
        except socket.timeout:
            pass
        try:
            d = a[0].recv(4000).decode(errors="replace")
            if d.startswith("BYE"):
                bye = d
        except socket.timeout:
            pass
    dt = time.time() - t_sig
    reason = re.search(r"(?mi)^Reason: *([^\r\n]*)", bye or "")
    print("farewell frames heard: %d | BYE %.1fs after SIGTERM | Reason: %s" % (loud, dt, reason and reason.group(1)))
    ok &= bye is not None and loud >= 30 and 3.5 < dt < 6 and reason is not None and "cause=503" in reason.group(1)
    gw.wait(timeout=5)
    print("vbgw exited:", gw.returncode); ok &= gw.returncode == 0
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in (gw, med):
        if p.poll() is None:
            p.kill()
err = gw.communicate(timeout=5)[1]
print("vbgw:", " | ".join(l for l in err.splitlines() if "drain" in l))

# a bot call: the bot hears shutdown and ends the call itself, long before the soft time
bl = socket.socket(); bl.bind(("127.0.0.1", 0)); bport = bl.getsockname()[1]; bl.close()
bot = subprocess.Popen(["./botengine", "-ws", "127.0.0.1:%d" % bport, "-grpc", "", "-on-shutdown", "hangup"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
time.sleep(0.3)
med = subprocess.Popen(["./vbgw-media", "-drain", "0", "-listen", M, "-media-ip", "127.0.0.1", "-rtp-min", "46700", "-rtp-max", "46749",
                        "-bot", "ws://127.0.0.1:%d/v0/session" % bport], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.4)
gw = subprocess.Popen(["./vbgw", "-listen", "127.0.0.1:%d" % SIG, "-media", M, "-bot", "-log", "off", "-drain-soft", "20s", "-drain", "30s"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
try:
    time.sleep(1.0)
    c = call("dr-bot")
    time.sleep(0.5)
    gw.send_signal(signal.SIGTERM)
    t_sig = time.time()
    until(c[0], lambda d: d.startswith("BYE"), 40)
    dt = time.time() - t_sig
    gw.wait(timeout=5)
    print("bot call: the bot ended it %.1fs after SIGTERM (soft time 20 s), vbgw exited %s" % (dt, gw.returncode)); ok &= dt < 3 and gw.returncode == 0
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in (gw, med):
        if p.poll() is None:
            p.kill()
    bot.terminate()
lines = bot.communicate(timeout=5)[0].splitlines()
print("bot engine:", lines[-1] if lines else "-"); ok &= any('"shutdown_deadline_ms":20000' in l and '"end":"bot_hangup"' in l for l in lines)

def ready_within(sec, want):
    end, r = time.time() + sec, None
    while time.time() < end:
        r = get("/readyz")
        if r[0] == want:
            return r
        time.sleep(0.25)
    return r

bl = socket.socket(); bl.bind(("127.0.0.1", 0)); bport = bl.getsockname()[1]; bl.close()
med = subprocess.Popen(["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-rtp-min", "46700", "-rtp-max", "46749",
                        "-bot", "ws://127.0.0.1:%d/bot" % bport, "-bot-probe", "300ms"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.4)
gw = subprocess.Popen(["./vbgw", "-listen", "127.0.0.1:%d" % SIG, "-media", M, "-bot", "-log", "off", "-admin", ADM],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(1.5)
    r = ready_within(3, 503)
    print("bot engine down: readyz", r[0], r[1].strip()); ok &= r[0] == 503 and "no bot engine" in r[1]
    bl = socket.socket(); bl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); bl.bind(("127.0.0.1", bport)); bl.listen(8)
    r = ready_within(6, 200)
    print("bot engine up: readyz", r[0]); ok &= r[0] == 200
    bl.close()
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in (gw, med):
        p.kill()
sys.exit(0 if ok else 1)
