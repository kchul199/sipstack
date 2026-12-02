#!/usr/bin/env python3
"""Client side of the TCP "L" tests over real sockets (see main.go).

    go build -o /tmp/ltest ./test/ltest && python3 test/ltest/ltest.py /tmp/ltest

Sources are several loopback addresses (127.0.0.2 ...), so per-source limits
see different peers. Prints one PASS/FAIL line per requirement."""
import socket, subprocess, sys, time, uuid, signal, re

SUT = sys.argv[1]
PORT = 5071
MAX, PER = 8, 3
results = []

def ok(req, cond, note):
    results.append((req, cond))
    print(("PASS" if cond else "FAIL"), req, "-", note, flush=True)

def options(sent_by, delay=0, call=None):
    call = call or uuid.uuid4().hex
    br = "z9hG4bK" + uuid.uuid4().hex[:12]
    extra = f"X-Delay: {delay}\r\n" if delay else ""
    return (f"OPTIONS sip:sut@127.0.0.1:{PORT} SIP/2.0\r\n"
            f"Via: SIP/2.0/TCP {sent_by};branch={br}\r\nMax-Forwards: 70\r\n"
            f"From: <sip:lt@example.com>;tag=f{br[-4:]}\r\nTo: <sip:sut@example.com>\r\n"
            f"Call-ID: {call}\r\nCSeq: 1 OPTIONS\r\n{extra}Content-Length: 0\r\n\r\n").encode(), br

def conn(src):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind((src, 0))
    s.settimeout(1.0)
    s.connect(("127.0.0.1", PORT))
    return s

def read_resp(s, t=1.0):
    s.settimeout(t)
    try:
        d = s.recv(65536)
    except (socket.timeout, ConnectionResetError):
        return None
    return d.decode(errors="replace") if d else ""

def ask(s, delay=0):
    """Send OPTIONS on s, return the response text (None: no answer, "": closed)."""
    h, p = s.getsockname()
    msg, br = options(f"{h}:{p}", delay)
    try:
        s.sendall(msg)
    except OSError:
        return ""
    r = read_resp(s)
    return r if r is None or r == "" or br in r else "WRONG:" + r

proc = subprocess.Popen([SUT, "-listen", f"127.0.0.1:{PORT}", "-max-conns", str(MAX), "-per-source", str(PER)],
                        stdout=subprocess.PIPE, text=True)
proc.stdout.readline()  # "ltest listening"
try:
    # TCP-007, TCP-014: the response comes back on the connection the request used
    a, b = conn("127.0.0.2"), conn("127.0.0.2")
    ha, pa = a.getsockname()
    msg, br = options(f"{ha}:{pa}")
    a.sendall(msg)
    ra = read_resp(a)
    rb = read_resp(b, 0.5)
    ok("TCP-007/TCP-014", ra is not None and "SIP/2.0 200" in ra and br in ra and rb is None,
       "200 on the request's connection, nothing on the other connection of the same source")
    rb2 = ask(b)
    ok("TCP-007", rb2 is not None and rb2.startswith("SIP/2.0 200"), "a request on the second connection is answered on it")

    # TCP-015: the request's connection is gone; the response opens a new connection
    # to the Via "received" address (sent-by names an unreachable host) and the sent-by port
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.3", 0)); lst.listen(4); lst.settimeout(3)
    lport = lst.getsockname()[1]
    c = conn("127.0.0.3")
    msg, br = options(f"192.0.2.99:{lport}", delay=400)
    c.sendall(msg)
    c.close()
    try:
        nc, peer = lst.accept()
        r = read_resp(nc, 2)
        ok("TCP-015", r is not None and "SIP/2.0 200" in r and br in r and "received=127.0.0.3" in r,
           f"connection closed: a new connection to received 127.0.0.3:{lport} carried the 200")
        nc.close()
    except socket.timeout:
        ok("TCP-015", False, "no new connection to the received address")

    # LIM-003: per source
    same = [conn("127.0.0.4") for _ in range(PER)]
    answered = [ask(s) for s in same]
    extra = conn("127.0.0.4")
    r_extra = ask(extra)
    other = conn("127.0.0.5")
    r_other = ask(other)
    ok("LIM-003", all(x and x.startswith("SIP/2.0 200") for x in answered) and not (r_extra and r_extra.startswith("SIP/2.0 200"))
       and r_other and r_other.startswith("SIP/2.0 200"),
       f"{PER} from one source answered, the {PER + 1}th refused, another source accepted")
    extra.close()

    # LIM-002: total connections (inbound and outbound count)
    live = [a, b] + same + [other]
    srcn, refused, accepted_more = 10, None, 0
    while refused is None and srcn < 40:
        s = conn(f"127.0.0.{srcn}")
        r = ask(s)
        if r and r.startswith("SIP/2.0 200"):
            live.append(s); accepted_more += 1
        else:
            refused = s
        srcn += 1
    proc.send_signal(signal.SIGUSR1)
    stats = proc.stdout.readline().strip()
    m = re.search(r"rejected=(\d+)", stats)
    ok("LIM-002", refused is not None and len(live) in (MAX - 1, MAX) and m and int(m.group(1)) >= 1,
       f"after {len(live)} live client connections (+ the server's own outbound one if still open) a new one is refused; {stats}")
    # recovery: closing one lets a new one in
    live.pop().close()
    time.sleep(0.3)
    s = conn("127.0.0.60")
    r = ask(s)
    ok("LIM-002", r is not None and r.startswith("SIP/2.0 200"), "after one connection closes, a new one is accepted again")
finally:
    proc.send_signal(signal.SIGTERM)
    proc.wait(5)
sys.exit(0 if all(c for _, c in results) else 1)
