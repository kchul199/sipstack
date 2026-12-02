# echobot -call: resolve a name with our DNS client (SRV), fail over from a
# server that answers 503 to the next one, and answer the call there (M4 S2-07).
# A tiny DNS responder and two fake SIP servers run here on loopback.
import socket, struct, subprocess, threading, time, sys

DNS_PORT, BAD, GOOD = 5354, 5191, 5192

def name(n):
    return b"".join(bytes([len(l)]) + l.encode() for l in n.split(".")) + b"\0"

def dns_server(sock):
    while True:
        try:
            q, a = sock.recvfrom(512)
        except OSError:
            return
        qid = q[:2]
        off, labels = 12, []
        while q[off]:
            labels.append(q[off + 1:off + 1 + q[off]].decode()); off += 1 + q[off]
        qname, qtype = ".".join(labels).lower(), struct.unpack("!H", q[off + 1:off + 3])[0]
        question = q[12:off + 5]
        ans = []
        if qtype == 33 and qname == "_sip._udp.pbx.test":  # SRV: the 503 server first, then the good one
            for prio, port, tgt in ((10, BAD, "bad.pbx.test"), (20, GOOD, "good.pbx.test")):
                rd = struct.pack("!HHH", prio, 0, port) + name(tgt)
                ans.append(name(qname) + struct.pack("!HHIH", 33, 1, 60, len(rd)) + rd)
        if qtype == 1 and qname in ("bad.pbx.test", "good.pbx.test"):
            ans.append(name(qname) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1"))
        rcode = 0 if ans or qname.endswith("pbx.test") else 3
        hdr = qid + struct.pack("!HHHHH", 0x8180 | rcode, 1, len(ans), 0, 0)
        sock.sendto(hdr + question + b"".join(ans), a)

def reply(req, code, extra="", body=""):
    lines = req.split("\r\n")
    keep = [l for l in lines[1:] if l.split(":")[0].lower() in ("via", "from", "call-id", "cseq")]
    to = [l for l in lines if l.lower().startswith("to:")][0] + ";tag=srv1"
    out = "SIP/2.0 %d X\r\n" % code + "\r\n".join(keep + [to]) + "\r\n" + extra
    out += "Content-Length: %d\r\n\r\n%s" % (len(body), body)
    return out.encode()

dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dns.bind(("127.0.0.1", DNS_PORT))
bad = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); bad.bind(("127.0.0.1", BAD)); bad.settimeout(10)
good = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); good.bind(("127.0.0.1", GOOD)); good.settimeout(10)
threading.Thread(target=dns_server, args=(dns,), daemon=True).start()
p = subprocess.Popen(["./echobot", "-listen", "127.0.0.1:5193", "-media-ip", "127.0.0.1", "-rtp-min", "46300", "-rtp-max", "46319",
                      "-log", "off", "-stats", "1s", "-shards", "2", "-grace", "0", "-call", "sip:1001@pbx.test", "-call-delay", "300ms",
                      "-dns", "127.0.0.1:%d" % DNS_PORT, "-dns-allow-loopback"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
ok = False
try:
    m, a = bad.recvfrom(4000); inv = m.decode()
    print("bad server got:", inv.split("\r\n")[0])
    bad.sendto(reply(inv, 503), a)
    m, a = good.recvfrom(4000); inv2 = m.decode()
    print("good server got:", inv2.split("\r\n")[0])
    same_cseq = [l for l in inv.split("\r\n") if l.startswith("CSeq")] == [l for l in inv2.split("\r\n") if l.startswith("CSeq")]
    sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 46400 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
    good.sendto(reply(inv2, 200, "Contact: <sip:1001@127.0.0.1:%d>\r\nContent-Type: application/sdp\r\n" % GOOD, sdp), a)
    m, _ = good.recvfrom(4000)
    print("good server got:", m.decode().split("\r\n")[0], "| same CSeq after failover:", same_cseq)
    ok = m.decode().startswith("ACK") and same_cseq
    time.sleep(1.2)
finally:
    p.terminate()
    out = p.communicate(timeout=5)[0]
stats = [l for l in out.splitlines() if "out_invites" in l]
print(stats[-1] if stats else "no stats line")
sys.exit(0 if ok and stats and '"out_failover":1' in stats[-1] and '"out_answered":1' in stats[-1] and '"panics":0' in stats[-1] else 1)
