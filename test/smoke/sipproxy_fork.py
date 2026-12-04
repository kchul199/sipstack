# sipproxy (M4 S5, PRX, FRK): a caller and two callees on loopback, the proxy between.
#   parallel: both callees ring, A answers, B gets CANCEL (and answers 487, which
#   the caller never sees); ACK and BYE follow the Record-Route.
#   serial (q): A busy (486) -> B rings and answers.
#   caller CANCEL: 200 for it, CANCEL on the ringing branch, 487 to the caller.
#   loop: the proxy as its own target -> 482 or 483, no endless forwarding.
#   -fork-cleanup: a second 200 goes up, and the proxy ACKs and BYEs that dialog (CMP-001).
import re, socket, subprocess, sys, time

PX = 5197

def sock(t=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); s.settimeout(t); return s

def recv(s, pred, n=30):
    for _ in range(n):
        d, a = s.recvfrom(8000)
        d = d.decode(errors="replace")
        if pred(d):
            return d, a
    raise RuntimeError("not received")

def start_line(m):
    return m.split("\r\n", 1)[0]

def headers(m, name):
    return re.findall(r"(?mi)^" + name + r": *([^\r\n]*)", m)

def reply(req, code, tag="", extra=""):
    lines = req.split("\r\n\r\n", 1)[0].split("\r\n")[1:]
    keep = [l for l in lines if l.split(":", 1)[0].lower() in ("via", "from", "call-id", "cseq", "record-route")]
    to = [l for l in lines if l.lower().startswith("to:")][0]
    if tag and ";tag=" not in to:
        to += ";tag=" + tag
    return ("SIP/2.0 %d X\r\n%s\r\n%s\r\n%sContent-Length: 0\r\n\r\n" % (code, "\r\n".join(keep), to, extra)).encode()

def invite(c, user, cid, branch):
    sp = c.getsockname()[1]
    return ("INVITE sip:%s@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK%s\r\nMax-Forwards: 70\r\n"
            "From: <sip:alice@x>;tag=a1\r\nTo: <sip:%s@x>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContact: <sip:alice@127.0.0.1:%d>\r\nContent-Length: 0\r\n\r\n"
            % (user, PX, sp, branch, user, cid, sp)).encode()

ok = True
caller, a, b = sock(), sock(), sock()
pa, pb = a.getsockname()[1], b.getsockname()[1]
px = subprocess.Popen(["./sipproxy", "-listen", "127.0.0.1:%d" % PX, "-log", "off", "-drain", "0",
                       "-route", "par=sip:par@127.0.0.1:%d,sip:par@127.0.0.1:%d" % (pa, pb),
                       "-route", "ser=sip:ser@127.0.0.1:%d|1,sip:ser@127.0.0.1:%d|0.5" % (pa, pb),
                       "-route", "loop=sip:loop@127.0.0.1:%d" % PX],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.5)
    P = ("127.0.0.1", PX)
    # --- parallel ---
    caller.sendto(invite(caller, "par", "px-1", "p1"), P)
    ia, fa = recv(a, lambda d: d.startswith("INVITE"))
    ib, fb = recv(b, lambda d: d.startswith("INVITE"))
    via_a, via_b = headers(ia, "Via")[0], headers(ib, "Via")[0]
    print("both callees got the INVITE, branches differ:", via_a != via_b, "| Record-Route:", headers(ia, "Record-Route"))
    ok &= via_a != via_b and headers(ia, "Record-Route") == ["<sip:127.0.0.1:%d;lr>" % PX] and headers(ia, "Max-Forwards") == ["69"]
    a.sendto(reply(ia, 100), fa); a.sendto(reply(ia, 180, "ta"), fa); b.sendto(reply(ib, 180, "tb"), fb)
    a.sendto(reply(ia, 200, "ta", "Contact: <sip:par@127.0.0.1:%d>\r\n" % pa), fa)
    cn, _ = recv(b, lambda d: d.startswith("CANCEL"))
    b.sendto(reply(cn, 200), fb); b.sendto(reply(ib, 487, "tb"), fb)
    recv(b, lambda d: d.startswith("ACK"))  # the proxy's ACK for the 487
    got = []
    while True:
        try:
            d, _ = caller.recvfrom(8000)
        except socket.timeout:
            break
        got.append(start_line(d.decode()).split(" ")[1])
        if got[-1] == "200":
            ok200 = d.decode()
            caller.settimeout(0.5)
    caller.settimeout(2.0)
    print("caller got:", got); ok &= "200" in got and "487" not in got and got.count("180") == 2
    rr = headers(ok200, "Record-Route")
    to = re.search(r"(?mi)^To: *([^\r\n]*)", ok200).group(1)
    sp = caller.getsockname()[1]
    ack = ("ACK sip:par@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKack1\r\nMax-Forwards: 70\r\nRoute: %s\r\n"
           "From: <sip:alice@x>;tag=a1\r\nTo: %s\r\nCall-ID: px-1\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n" % (pa, sp, rr[0], to)).encode()
    caller.sendto(ack, P)
    ack_a, _ = recv(a, lambda d: d.startswith("ACK"))
    print("ACK via the proxy:", start_line(ack_a)); ok &= start_line(ack_a).startswith("ACK sip:par@127.0.0.1:%d" % pa)
    bye = ("BYE sip:alice@127.0.0.1:%d SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bKbyeA\r\nMax-Forwards: 70\r\nRoute: %s\r\n"
           "From: %s\r\nTo: <sip:alice@x>;tag=a1\r\nCall-ID: px-1\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n" % (sp, pa, rr[0], to)).encode()
    a.sendto(bye, P)
    bye_c, fc = recv(caller, lambda d: d.startswith("BYE"))
    caller.sendto(reply(bye_c, 200), fc)
    r, _ = recv(a, lambda d: d.startswith("SIP/2.0"))
    print("BYE from the callee reached the caller, 200 back:", start_line(r)); ok &= start_line(r).startswith("SIP/2.0 200")
    # --- serial ---
    caller.sendto(invite(caller, "ser", "px-2", "s1"), P)
    ia, fa = recv(a, lambda d: d.startswith("INVITE"))
    b.settimeout(0.4)
    try:
        recv(b, lambda d: d.startswith("INVITE"), 1); early = True
    except (socket.timeout, RuntimeError):
        early = False
    b.settimeout(2.0)
    a.sendto(reply(ia, 486, "ta"), fa)
    ib, fb = recv(b, lambda d: d.startswith("INVITE"))
    b.sendto(reply(ib, 180, "tb"), fb); b.sendto(reply(ib, 200, "tb"), fb)
    r, _ = recv(caller, lambda d: d.startswith("SIP/2.0 200") or d.startswith("SIP/2.0 486"))
    print("serial: B only after A's 486:", not early, "| caller got", start_line(r)); ok &= not early and start_line(r).startswith("SIP/2.0 200")
    # --- caller CANCEL ---
    inv = invite(caller, "ser", "px-3", "c1")
    caller.sendto(inv, P)
    ia, fa = recv(a, lambda d: d.startswith("INVITE"))
    a.sendto(reply(ia, 180, "ta"), fa)
    recv(caller, lambda d: d.startswith("SIP/2.0 180"))
    cancel = inv.decode().replace("INVITE sip", "CANCEL sip", 1).replace("CSeq: 1 INVITE", "CSeq: 1 CANCEL").encode()
    caller.sendto(cancel, P)
    r, _ = recv(caller, lambda d: "CANCEL" in d.split("\r\n\r\n")[0] and d.startswith("SIP/2.0"))
    cn, _ = recv(a, lambda d: d.startswith("CANCEL"))
    a.sendto(reply(cn, 200), fa); a.sendto(reply(ia, 487, "ta"), fa)
    r2, _ = recv(caller, lambda d: d.startswith("SIP/2.0 487"))
    print("caller CANCEL:", start_line(r), "->", start_line(r2)); ok &= start_line(r).startswith("SIP/2.0 200")
    # --- loop ---
    caller.sendto(invite(caller, "loop", "px-4", "l1"), P)
    r, _ = recv(caller, lambda d: re.match(r"SIP/2.0 [3-6]", d) is not None)
    print("proxy as its own target:", start_line(r)); ok &= start_line(r)[8:11] in ("482", "483")
except Exception as e:
    print("FAILED:", e); ok = False
finally:
    px.terminate()
    px.wait(5)

# --- stateless mode (PRX-019..023): one target, the same every time; CANCEL follows the INVITE
ok2 = True
caller, a = sock(), sock()
pa = a.getsockname()[1]
px = subprocess.Popen(["./sipproxy", "-mode", "stateless", "-listen", "127.0.0.1:%d" % PX, "-log", "off",
                       "-route", "sl=sip:sl@127.0.0.1:%d" % pa], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.5)
    P = ("127.0.0.1", PX)
    inv = invite(caller, "sl", "px-sl", "sl1")
    caller.sendto(inv, P)
    i1, fa = recv(a, lambda d: d.startswith("INVITE"))
    caller.sendto(inv, P)  # a retransmission: forwarded again, same branch
    i2, _ = recv(a, lambda d: d.startswith("INVITE"))
    a.sendto(reply(i1, 180, "ts"), fa)
    r, _ = recv(caller, lambda d: d.startswith("SIP/2.0 180"))
    caller.sendto(inv.decode().replace("INVITE sip", "CANCEL sip", 1).replace("CSeq: 1 INVITE", "CSeq: 1 CANCEL").encode(), P)
    c1, _ = recv(a, lambda d: d.startswith("CANCEL"))
    b = lambda m: headers(m, "Via")[0]
    print("stateless: retransmission and CANCEL with the INVITE's branch:", b(i1) == b(i2) == b(c1), "| 180 back to the caller:", start_line(r))
    ok2 &= b(i1) == b(i2) == b(c1) and headers(i1, "Max-Forwards") == ["69"]
    a.sendto(reply(c1, 200), fa); a.sendto(reply(i1, 487, "ts"), fa)
    r, _ = recv(caller, lambda d: d.startswith("SIP/2.0 487"))
    print("stateless: 487 back:", start_line(r)); ok2 &= True
except Exception as e:
    print("FAILED (stateless):", e); ok2 = False
finally:
    px.terminate(); px.wait(5)
# --- -fork-cleanup (CMP-001): both callees answer 200; both 200s go up, and the
# proxy itself ACKs and BYEs the second dialog
ok3 = True
caller, a, b = sock(), sock(), sock()
pa, pb = a.getsockname()[1], b.getsockname()[1]
px = subprocess.Popen(["./sipproxy", "-listen", "127.0.0.1:%d" % PX, "-log", "off", "-drain", "0", "-fork-cleanup",
                       "-route", "par=sip:par@127.0.0.1:%d,sip:par@127.0.0.1:%d" % (pa, pb)],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(0.5)
    P = ("127.0.0.1", PX)
    caller.sendto(invite(caller, "par", "px-fc", "fc1"), P)
    ia, fa = recv(a, lambda d: d.startswith("INVITE"))
    ib, fb = recv(b, lambda d: d.startswith("INVITE"))
    a.sendto(reply(ia, 200, "ta", "Contact: <sip:par@127.0.0.1:%d>\r\n" % pa), fa)
    time.sleep(0.1)
    b.sendto(reply(ib, 200, "tb", "Contact: <sip:par@127.0.0.1:%d>\r\n" % pb), fb)
    got = []
    for _ in range(2):
        r, _ = recv(caller, lambda d: d.startswith("SIP/2.0 200"))
        got.append(headers(r, "To")[0])
    ack, _ = recv(b, lambda d: d.startswith("ACK"))
    bye, fbye = recv(b, lambda d: d.startswith("BYE"))
    b.sendto(reply(bye, 200), fbye)
    print("fork-cleanup: caller got two 200s:", len(got) == 2, "| B got ACK and BYE from the proxy:",
          start_line(ack), "/", start_line(bye))
    ok3 &= len(got) == 2 and ";tag=tb" in headers(bye, "To")[0] and ";tag=tb" in headers(ack, "To")[0]
except Exception as e:
    print("FAILED (fork-cleanup):", e); ok3 = False
finally:
    px.terminate(); px.wait(5)
sys.exit(0 if ok and ok2 and ok3 else 1)
