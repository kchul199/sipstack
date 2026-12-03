# vbgw + vbgw-media + test bot engine over TLS (M5 F2, BTL-001..004, BTL-006):
#   wss:// and grpcs:// with our CA and a client certificate: 180, 200, RTP back through the bot
#   a bot engine whose certificate our CA did not sign: the call is refused, nothing answered 200
import re, socket, struct, subprocess, sys, tempfile, os, time

MEDIA, SIG, WS, GRPC = "127.0.0.1:7172", 5397, "127.0.0.1:8281", "127.0.0.1:9291"
D = tempfile.mkdtemp()
def mk(*a):
    subprocess.run(["./mkcert", "-dir", D] + list(a), check=True)
mk("-ca"); mk("-name", "bot", "-san", "127.0.0.1,bot.local"); mk("-name", "media", "-san", "media.local")
P = lambda n: os.path.join(D, n)
E = tempfile.mkdtemp()  # a second CA for the wrong-certificate case
subprocess.run(["./mkcert", "-dir", E, "-ca"], check=True)

def sock(t=3.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); s.settimeout(t); return s

def sdp(port):
    return ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n" % port)

def req(m, cseq, sp, cid, to="", body=""):
    h = ("%s sip:1588@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d%s\r\nMax-Forwards: 70\r\n"
         "From: <sip:0101234@x>;tag=f1\r\nTo: <sip:1588@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:c@127.0.0.1:%d>\r\n"
         % (m, SIG, sp, m, cseq, cid, to, cid, cseq, m, sp))
    if body:
        return (h + "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)).encode()
    return (h + "Content-Length: 0\r\n\r\n").encode()

def final(s):
    while True:
        d = s.recv(4000).decode(errors="replace")
        code = int(d.split(" ", 2)[1])
        if code >= 200:
            return d

procs, ok = [], True
def start(args):
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); procs.append(p); return p

def run(name, url, ca, want200):
    global ok
    cid = "tls-" + re.sub(r"[^a-z]+", "-", name)
    med = start(["./vbgw-media", "-drain", "0", "-listen", MEDIA, "-media-ip", "127.0.0.1", "-rtp-min", "46700", "-rtp-max", "46799",
                 "-bot", url, "-bot-token", "t0k", "-bot-ca", ca, "-bot-cert", P("media.pem"), "-bot-key", P("media-key.pem"), "-bot-probe", "0"])
    time.sleep(0.3)
    sig = start(["./vbgw", "-drain", "0", "-listen", "127.0.0.1:%d" % SIG, "-media", MEDIA, "-bot", "-log", "off"])
    time.sleep(0.5)
    sip, media = sock(8.0), sock(0.3)
    sp = sip.getsockname()[1]
    sip.sendto(req("INVITE", 1, sp, cid, body=sdp(media.getsockname()[1])), ("127.0.0.1", SIG))
    r = final(sip)
    got200 = r.startswith("SIP/2.0 200")
    if got200:
        port = int(re.search(r"m=audio (\d+)", r.split("\r\n\r\n", 1)[1]).group(1))
        to = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", r).group(1)
        sip.sendto(req("ACK", 1, sp, cid, to=to), ("127.0.0.1", SIG))
        for i in range(30):
            media.sendto(struct.pack("!BBHII", 0x80, 0, i, i * 160, 99) + b"\x55" * 160, ("127.0.0.1", port)); time.sleep(0.02)
        back = 0
        try:
            while True:
                media.recv(2000); back += 1
        except socket.timeout:
            pass
        print(name, ": answered, RTP back through the bot:", back); ok &= want200 and back >= 25
        sip.sendto(req("BYE", 2, sp, cid, to=to), ("127.0.0.1", SIG))
    else:
        print(name, ": refused:", r.split("\r\n")[0]); ok &= not want200
    sig.terminate(); med.terminate(); sig.wait(5); med.wait(5); procs.remove(sig); procs.remove(med)
    sip.close(); media.close()

bot = start(["./botengine", "-ws", WS, "-grpc", GRPC, "-token", "t0k", "-tls-cert", P("bot.pem"), "-tls-key", P("bot-key.pem"), "-tls-client-ca", P("ca.pem")])
try:
    time.sleep(0.3)
    run("wss", "wss://%s/v0/session" % WS, P("ca.pem"), True)
    run("grpcs", "grpcs://%s" % GRPC, P("ca.pem"), True)
    run("grpcs, untrusted bot certificate", "grpcs://%s" % GRPC, os.path.join(E, "ca.pem"), False)
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in procs:
        p.terminate()
sys.exit(0 if ok else 1)
