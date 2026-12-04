# Registration to a trunk with SIP Outbound (M5 F11): vbgw -register with a
# registrar played here in Python.
#   REGISTER with +sip.instance, reg-id, Supported: outbound, path; /readyz
#   says "registration" until it is in place; 401 is answered with
#   credentials (password from the environment); 200 with Require: outbound
#   and Flow-Timer starts STUN keepalives on the SIP socket; SIGTERM removes
#   the binding (Expires 0); the instance id survives a restart.
import json, os, re, socket, struct, subprocess, sys, tempfile, time, urllib.request, urllib.error

M, ADM, SIG, REG = "127.0.0.1:7083", "127.0.0.1:9211", 5221, 5222
D = tempfile.mkdtemp()
regs = os.path.join(D, "regs.json")
inst = os.path.join(D, "vbgw.instance")
json.dump({"registrations": [{"name": "pbx", "registrar": "sip:pbx.example.com", "aor": "sip:1000@pbx.example.com",
                              "next_hop": "127.0.0.1:%d" % REG, "password_env": "PBX_PW", "expires": 600, "outbound": True}]}, open(regs, "w"))
ok = True

def check(name, good):
    global ok
    print(("PASS " if good else "FAIL ") + name)
    ok &= good

def readyz():
    try:
        with urllib.request.urlopen("http://%s/readyz" % ADM, timeout=2) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except OSError:
        return 0, ""

def resp(req, code, extra=""):
    lines = req.split("\r\n")
    keep = [l for l in lines[1:] if l.split(":")[0].lower() in ("via", "from", "call-id", "cseq")]
    to = [l for l in lines if l.lower().startswith("to:")][0]
    if code >= 200 and ";tag=" not in to:
        to += ";tag=r1"
    return "SIP/2.0 %d X\r\n%s\r\n%s\r\n%sContent-Length: 0\r\n\r\n" % (code, "\r\n".join(keep), to, extra)

def recv_sip(s, until):
    while True:
        s.settimeout(max(0.1, until - time.time()))
        b, a = s.recvfrom(65535)
        if b[:1] < b"\x04":  # STUN
            return None, b, a
        return b.decode(), None, a

reg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
reg.bind(("127.0.0.1", REG))
procs = []
def start(args, env=None):
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    procs.append(p)
    return p
try:
    start(["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-rtp-min", "47000", "-rtp-max", "47099"])
    time.sleep(0.4)
    gw = start(["./vbgw", "-listen", "127.0.0.1:%d" % SIG, "-media", M, "-admin", ADM, "-drain", "0", "-log", "off",
                "-register", regs, "-instance-file", inst], env=dict(os.environ, PBX_PW="s3cret"))
    m, _, a = recv_sip(reg, time.time() + 8)
    c = re.search(r"\r\nContact: ([^\r\n]*)", m).group(1)
    check("REGISTER: instance, reg-id, outbound (%s)" % c[:90], "+sip.instance=\"<urn:uuid:" in c and "reg-id=1" in c and "Supported: outbound, path" in m)
    time.sleep(1.0)
    code, body = readyz()
    check("readyz before registration: %d %s" % (code, body.strip()), code == 503 and "registration" in body)
    reg.sendto(resp(m, 401, 'WWW-Authenticate: Digest realm="pbx", nonce="abc", algorithm=MD5\r\n').encode(), a)
    end = time.time() + 5
    while True:  # retransmissions of the first REGISTER may be queued
        m2, _, a = recv_sip(reg, end)
        if m2 and "CSeq: 2 REGISTER" in m2:
            break
    check("REGISTER again with credentials", "Authorization: Digest" in m2 and 'username="1000"' in m2 and "s3cret" not in m2)
    reg.sendto(resp(m2, 200, "Contact: %s;expires=600\r\nRequire: outbound\r\nFlow-Timer: 2\r\n" % c).encode(), a)
    for _ in range(30):
        code, body = readyz()
        if code == 200:
            break
        time.sleep(0.2)
    check("readyz after registration: %d %s" % (code, body.strip()), code == 200)
    end = time.time() + 6
    while True:
        _, st, a = recv_sip(reg, end)
        if st is not None:
            break
    check("STUN keepalive on the SIP socket", st is not None and st[4:8] == b"\x21\x12\xa4\x42")
    tx = st[8:20]
    reg.sendto(struct.pack("!HHI", 0x0101, 0, 0x2112A442) + tx, a)
    gw.terminate()
    m3, _, a = None, None, None
    end = time.time() + 6
    while time.time() < end:
        m3, _, a = recv_sip(reg, end)
        if m3 and m3.startswith("REGISTER"):
            break
    check("unregister on SIGTERM", m3 is not None and "Expires: 0" in m3)
    if m3:
        reg.sendto(resp(m3, 200).encode(), a)
    gw.wait(8)
    first = open(inst).read().strip()
    gw = start(["./vbgw", "-listen", "127.0.0.1:%d" % SIG, "-media", M, "-admin", ADM, "-drain", "0", "-log", "off",
                "-register", regs, "-instance-file", inst], env=dict(os.environ, PBX_PW="s3cret"))
    m4, _, _ = recv_sip(reg, time.time() + 8)
    check("same instance after a restart", first in m4)
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    for p in procs:
        p.terminate()
        try:
            p.wait(5)
        except Exception:
            p.kill()
sys.exit(0 if ok else 1)
