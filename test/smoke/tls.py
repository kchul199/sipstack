# SIP over TLS (M5 F1, TLS-001, TLS-016, TLS-018, TLS-021): echobot with a
# TLS listener and certificates from tools/mkcert.
#   a sips call over TLS: 200 with a sips Contact on our TLS port, ACK, BYE
#   -tls-client-auth require: a client without a certificate is refused,
#   one with a certificate from the CA gets OPTIONS answered
#   a bad key or an expired certificate: exit 2
import os, re, socket, ssl, subprocess, sys, tempfile, time

D = tempfile.mkdtemp()
def mk(*a):
    subprocess.run(["./mkcert", "-dir", D] + list(a), check=True)
mk("-ca")
mk("-name", "server", "-san", "sip:example.com,example.com,127.0.0.1")
mk("-name", "client", "-san", "sip:client.example")
mk("-name", "old", "-san", "example.com", "-days", "-1")
P = lambda n: os.path.join(D, n)
UDP, TLS = 5297, 5298

def bot(*extra):
    return subprocess.Popen(["./echobot", "-listen", "127.0.0.1:%d" % UDP, "-media-ip", "127.0.0.1", "-rtp-min", "46300", "-rtp-max", "46319",
                             "-log", "off", "-stats", "0", "-shards", "1", "-rx-timeout", "0",
                             "-tls-listen", "127.0.0.1:%d" % TLS, "-tls-cert", P("server.pem"), "-tls-key", P("server-key.pem"), "-tls-ca", P("ca.pem")] + list(extra),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def conn(cert=True):
    ctx = ssl.create_default_context(cafile=P("ca.pem"))
    if cert:
        ctx.load_cert_chain(P("client.pem"), P("client-key.pem"))
    s = socket.create_connection(("127.0.0.1", TLS), timeout=3)
    return ctx.wrap_socket(s, server_hostname="example.com")

def read_msg(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(4096)
        if not d:
            raise RuntimeError("closed")
        buf += d
    head, rest = buf.split(b"\r\n\r\n", 1)
    n = int(re.search(rb"(?i)\r\ncontent-length: *(\d+)", head).group(1))
    while len(rest) < n:
        rest += s.recv(4096)
    return (head + b"\r\n\r\n" + rest[:n]).decode()

def req(s, m, cseq, ruri, to="", body=""):
    lp = s.getsockname()[1]
    h = (f"{m} {ruri} SIP/2.0\r\nVia: SIP/2.0/TLS 127.0.0.1:{lp};branch=z9hG4bK{m}{cseq}\r\nMax-Forwards: 70\r\n"
         f"From: <sips:a@client.example>;tag=f1\r\nTo: <{ruri}>{to}\r\nCall-ID: tls1@x\r\nCSeq: {cseq} {m}\r\nContact: <sips:a@127.0.0.1:{lp}>\r\n")
    if body:
        h += f"Content-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}"
    else:
        h += "Content-Length: 0\r\n\r\n"
    s.sendall(h.encode())

ok = True
p = bot()
try:
    time.sleep(0.6)
    s = conn(cert=False)
    sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    ruri = "sips:echo@example.com"
    req(s, "INVITE", 1, ruri, body=sdp)
    resp = read_msg(s)
    while resp.split("\r\n", 1)[0].split(" ")[1] < "200":
        resp = read_msg(s)
    contact = re.search(r"(?m)^Contact: *<([^>]*)>", resp).group(1)
    to = re.search(r"\r\nTo: [^\r\n]*?(;tag=[^\r\n;]*)", resp).group(1)
    print("sips INVITE over TLS:", resp.split("\r\n", 1)[0], "| Contact:", contact)
    ok &= resp.startswith("SIP/2.0 200") and contact == "sips:echo@127.0.0.1:%d" % TLS
    req(s, "ACK", 1, ruri, to=to)
    req(s, "BYE", 2, ruri, to=to)
    r = read_msg(s)
    print("BYE over TLS:", r.split("\r\n", 1)[0]); ok &= r.startswith("SIP/2.0 200")
    # a sip: INVITE over TLS: our Contact says transport=tls, so a peer
    # following RFC 3263 comes back over TLS, not UDP to the TLS port
    # (rfc review R3, D-47)
    req(s, "INVITE", 3, "sip:echo@example.com", body=sdp)
    resp = read_msg(s)
    while resp.split("\r\n", 1)[0].split(" ")[1] < "200":
        resp = read_msg(s)
    contact = re.search(r"(?m)^Contact: *<([^>]*)>", resp).group(1)
    print("sip INVITE over TLS:", resp.split("\r\n", 1)[0], "| Contact:", contact)
    ok &= resp.startswith("SIP/2.0 200") and contact == "sip:echo@127.0.0.1:%d;transport=tls" % TLS
    s.close()
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    p.terminate(); p.wait(5)

p = bot("-tls-client-auth", "require")
try:
    time.sleep(0.6)
    refused = False
    try:
        s = conn(cert=False)
        req(s, "OPTIONS", 1, "sips:echo@example.com")
        refused = s.recv(10) == b""
    except (ssl.SSLError, OSError):
        refused = True
    s = conn(cert=True)
    req(s, "OPTIONS", 1, "sips:echo@example.com")
    r = read_msg(s)
    print("client auth: without certificate refused:", refused, "| with one:", r.split("\r\n", 1)[0])
    ok &= refused and r.startswith("SIP/2.0 200")
except Exception as e:
    print("FAILED (client auth):", e); ok = False
finally:
    p.terminate(); p.wait(5)

for name, args in (("bad key", ["-tls-key", P("client-key.pem")]), ("expired", ["-tls-cert", P("old.pem"), "-tls-key", P("old-key.pem")])):
    q = bot(*args)
    rc = q.wait(5)
    print("start with %s: exit %d" % (name, rc)); ok &= rc == 2
sys.exit(0 if ok else 1)
