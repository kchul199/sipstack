# vbgw with two media processes (M4 S5, MCT-011, MCT-015):
#   two echo calls land on different media processes; one media process is killed:
#   its call gets BYE from vbgw, the other call keeps its echo, vbgw stays up,
#   a new call is answered by the survivor; the killed one restarts and is used again
import json, re, socket, struct, subprocess, sys, time

SIG, M1, M2 = 5199, "127.0.0.1:7074", "127.0.0.1:7075"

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
    return sip, media, port

def media(addr, lo):
    return subprocess.Popen(["./vbgw-media", "-drain", "0", "-listen", addr, "-media-ip", "127.0.0.1", "-rtp-min", str(lo), "-rtp-max", str(lo + 49), "-tone", "0"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

procs, ok = [], True
m1, m2 = media(M1, 46800), media(M2, 46850)
procs += [m1, m2]
time.sleep(0.4)
sig = subprocess.Popen(["./vbgw", "-drain", "0", "-listen", "127.0.0.1:%d" % SIG, "-media", M1 + "," + M2, "-log", "off", "-stats", "500ms"],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
procs.append(sig)
try:
    time.sleep(1.0)
    a = call("ha-1")
    b = call("ha-2")
    on1 = [c for c in (a, b) if 46800 <= c[2] < 46850]
    on2 = [c for c in (a, b) if 46850 <= c[2] < 46900]
    print("calls on media 1/2:", len(on1), len(on2)); ok &= len(on1) == 1 and len(on2) == 1
    print("echo before the kill:", echo(on1[0][1], on1[0][2]), echo(on2[0][1], on2[0][2]))
    m1.kill(); m1.wait()
    t0 = time.time()
    on1[0][0].settimeout(5)  # the BYE comes after Grace (2 s): longer than one recv
    bye = until(on1[0][0], lambda d: d.startswith("BYE"))
    print("call on the killed media got BYE after %.1fs" % (time.time() - t0)); ok &= time.time() - t0 < 5
    back = echo(on2[0][1], on2[0][2])
    print("call on the other media still echoes:", back); ok &= back >= 10
    c = call("ha-3")
    print("new call answered on the survivor:", 46850 <= c[2] < 46900, "| vbgw alive:", sig.poll() is None)
    ok &= 46850 <= c[2] < 46900 and sig.poll() is None
    m1 = media(M1, 46800); procs.append(m1)
    time.sleep(2.5)  # reconnect (backoff up to 2 s)
    d = call("ha-4")
    print("after the restart, the new call goes to the emptier media 1:", 46800 <= d[2] < 46850); ok &= 46800 <= d[2] < 46850
    time.sleep(0.6)
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in procs:
        p.terminate()
out = sig.communicate(timeout=5)[0]
stats = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
if stats:
    s = stats[-1]
    print("vbgw stats: media_up %s lost %s reconnects %s ended %s" % (s["media_up"], s["media_lost"], s["media_reconnects"], s["media_ended"]))
    ok &= s["media_lost"] >= 1 and s["media_ended"] == 1 and s["media_reconnects"] >= 1
sys.exit(0 if ok else 1)
