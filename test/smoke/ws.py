# SIP over WebSocket (M5 F7, RFC 7118): echobot with -ws-listen and
# -wss-listen, a client in plain Python standing in for a browser.
#   ws: upgrade with the sip sub-protocol, INVITE (.invalid Via and Contact)
#       -> 200 on the connection as one text frame, ACK, BYE -> 200
#   an Origin not on -ws-origins: 403; ping -> pong
#   wss: the same certificate as -tls-cert, OPTIONS -> 200
import base64, os, re, socket, ssl, struct, subprocess, sys, tempfile, time

D = tempfile.mkdtemp()
subprocess.run(["./mkcert", "-dir", D, "-ca"], check=True)
subprocess.run(["./mkcert", "-dir", D, "-name", "server", "-san", "example.com,127.0.0.1"], check=True)
P = lambda n: os.path.join(D, n)
UDP, WS, WSS = 5293, 5294, 5295
ORIGIN = "https://app.example.com"

def upgrade(s, origin=ORIGIN):
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(("GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
               "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Protocol: sip\r\nOrigin: %s\r\n\r\n" % (key, origin)).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return buf.split(b"\r\n", 1)[0].decode()

def send(s, op, payload):
    mask = os.urandom(4)
    n = len(payload)
    head = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack("!H", n))
    s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

def recv_exact(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise RuntimeError("closed")
        b += d
    return b

def frame(s):
    h = recv_exact(s, 2)
    if h[1] & 0x80:
        raise RuntimeError("masked server frame")
    n = h[1] & 0x7f
    if n == 126:
        n = struct.unpack("!H", recv_exact(s, 2))[0]
    elif n == 127:
        n = struct.unpack("!Q", recv_exact(s, 8))[0]
    return h[0] & 0x0f, recv_exact(s, n)

def sip(s, m, cseq, to="", body=""):
    h = ("%s sip:echo@example.com SIP/2.0\r\nVia: SIP/2.0/WS df7jal23ls0d.invalid;branch=z9hG4bK%s%d\r\nMax-Forwards: 70\r\n"
         "From: <sip:web@example.com>;tag=w1\r\nTo: <sip:echo@example.com>%s\r\nCall-ID: ws1@x\r\nCSeq: %d %s\r\n"
         "Contact: <sip:web@df7jal23ls0d.invalid;transport=ws>\r\n" % (m, m, cseq, to, cseq, m))
    if body:
        h += "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
    else:
        h += "Content-Length: 0\r\n\r\n"
    send(s, 1, h.encode())

def final(s):
    while True:
        op, p = frame(s)
        t = p.decode(errors="replace")
        if op == 1 and t.startswith("SIP/2.0 ") and not t.startswith("SIP/2.0 1"):
            return t

ok = True
bot = subprocess.Popen(["./echobot", "-listen", "127.0.0.1:%d" % UDP, "-media-ip", "127.0.0.1", "-rtp-min", "46320", "-rtp-max", "46339",
                        "-log", "off", "-stats", "0", "-shards", "1", "-rx-timeout", "0",
                        "-ws-listen", "127.0.0.1:%d" % WS, "-wss-listen", "127.0.0.1:%d" % WSS, "-ws-origins", ORIGIN,
                        "-tls-cert", P("server.pem"), "-tls-key", P("server-key.pem")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.6)
    s = socket.create_connection(("127.0.0.1", WS), timeout=3)
    st = upgrade(s)
    print("ws upgrade:", st); ok &= st.startswith("HTTP/1.1 101")
    sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    sip(s, "INVITE", 1, body=sdp)
    r = final(s)
    to = re.search(r"\r\nTo: [^\r\n]*?(;tag=[^\r\n;]*)", r).group(1)
    print("INVITE over ws:", r.split("\r\n", 1)[0]); ok &= r.startswith("SIP/2.0 200")
    sip(s, "ACK", 1, to=to)
    send(s, 9, b"hi")
    op, p = frame(s)
    print("ping -> opcode %d %r" % (op, p)); ok &= op == 10 and p == b"hi"
    sip(s, "BYE", 2, to=to)
    r = final(s)
    print("BYE over ws:", r.split("\r\n", 1)[0]); ok &= r.startswith("SIP/2.0 200")
    s.close()
    s = socket.create_connection(("127.0.0.1", WS), timeout=3)
    st = upgrade(s, "https://evil.example")
    print("other origin:", st); ok &= " 403 " in st
    s.close()
    ctx = ssl.create_default_context(cafile=P("ca.pem"))
    s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", WSS), timeout=3), server_hostname="example.com")
    st = upgrade(s)
    sip(s, "OPTIONS", 1)
    r = final(s)
    print("wss:", st, "| OPTIONS:", r.split("\r\n", 1)[0]); ok &= st.startswith("HTTP/1.1 101") and r.startswith("SIP/2.0 200")
    s.close()
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    bot.terminate(); bot.wait(5)
sys.exit(0 if ok else 1)
