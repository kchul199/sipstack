# vbgw -srtp required + vbgw-media, echo mode (M5 F3, SRT-013, SRT-020):
#   1. a plain RTP/AVP offer is refused with 488
#   2. an RTP/SAVP offer is answered RTP/SAVP with an a=crypto of the offer's tag and suite,
#      and the media process sends SRTP: every packet is 12 + 160 + 10 bytes (the 80-bit tag)
#   (plain RTP dropped on an SRTP leg is covered by mediasrv TestBridgeSRTPToPlain)
import base64, re, socket, subprocess, sys, time

MEDIA, SIG = "127.0.0.1:7181", 5297

def sock(t=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); s.settimeout(t); return s

def sdp(port, savp):
    p = "RTP/SAVP" if savp else "RTP/AVP"
    s = ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio %d %s 0\r\n"
         "a=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n" % (port, p))
    if savp:
        s += "a=crypto:7 AES_CM_128_HMAC_SHA1_80 inline:%s\r\n" % base64.b64encode(bytes(range(30))).decode()
    return s

def req(m, cseq, sp, cid, to="", body=""):
    h = ("%s sip:bot@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s%d%s\r\nMax-Forwards: 70\r\n"
         "From: <sip:caller@x>;tag=f1\r\nTo: <sip:bot@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContact: <sip:caller@127.0.0.1:%d>\r\n"
         % (m, SIG, sp, m, cseq, cid, to, cid, cseq, m, sp))
    if body:
        return (h + "Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)).encode()
    return (h + "Content-Length: 0\r\n\r\n").encode()

def final(s):
    while True:
        d = s.recv(4000).decode(errors="replace")
        if int(d.split(" ", 2)[1]) >= 200:
            return d

procs, ok = [], True
try:
    procs.append(subprocess.Popen(["./vbgw-media", "-drain", "0", "-listen", MEDIA, "-media-ip", "127.0.0.1",
                                   "-rtp-min", "46700", "-rtp-max", "46799", "-tone", "50"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(0.4)
    procs.append(subprocess.Popen(["./vbgw", "-drain", "0", "-listen", "127.0.0.1:%d" % SIG, "-media", MEDIA, "-log", "off", "-srtp", "required"],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(0.6)
    sip, media = sock(), sock(0.5)
    sp, mp = sip.getsockname()[1], media.getsockname()[1]

    sip.sendto(req("INVITE", 1, sp, "plain@x", body=sdp(mp, False)), ("127.0.0.1", SIG))
    r = final(sip)
    print("plain offer:", r.split("\r\n")[0]); ok &= r.startswith("SIP/2.0 488")
    t488 = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", r)
    sip.sendto(req("ACK", 1, sp, "plain@x", to=t488.group(1) if t488 else ""), ("127.0.0.1", SIG))

    sip.sendto(req("INVITE", 1, sp, "srtp@x", body=sdp(mp, True)), ("127.0.0.1", SIG))
    r = final(sip)
    body = r.split("\r\n\r\n", 1)[1]
    m = re.search(r"m=audio (\d+) (\S+)", body)
    cr = re.search(r"a=crypto:(\d+) (\S+) inline:(\S+)", body)
    print("SAVP offer:", r.split("\r\n")[0], m.group(2) if m else None, cr.group(1, 2) if cr else None)
    ok &= r.startswith("SIP/2.0 200") and m is not None and m.group(2) == "RTP/SAVP" and cr is not None and cr.group(1) == "7" and cr.group(2) == "AES_CM_128_HMAC_SHA1_80"
    ok &= cr is not None and len(base64.b64decode(cr.group(3))) == 30 and base64.b64decode(cr.group(3)) != bytes(range(30))
    to = re.search(r"\r\nTo: .*?(;tag=[^\r\n]*)", r).group(1)
    sip.sendto(req("ACK", 1, sp, "srtp@x", to=to), ("127.0.0.1", SIG))
    port = int(m.group(1))
    sizes = []
    end = time.time() + 1.0
    while time.time() < end:
        try:
            sizes.append(len(media.recv(2000)))
        except socket.timeout:
            break
    print("media process sends", len(sizes), "packets, sizes", sorted(set(sizes)))
    ok &= len(sizes) >= 10 and set(sizes) == {12 + 160 + 10}
    sip.sendto(req("BYE", 2, sp, "srtp@x", to=to), ("127.0.0.1", SIG))
    while True:
        r = final(sip)
        if "BYE" in r.split("CSeq:", 1)[1].split("\r\n", 1)[0]:
            break
    print("BYE:", r.split("\r\n")[0]); ok &= r.startswith("SIP/2.0 200")
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(5)
        except Exception:
            p.kill()
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
