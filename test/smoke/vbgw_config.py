# vbgw and vbgw-media start checks and admin paths (M4 review P1/P2, service review V14):
#   bad settings end the program at once with a reason (exit code 2) instead of a
#   process that is "ready" while every call fails; POST /drain starts vbgw's drain;
#   vbgw-media has /readyz and /metrics of its own; vbgw's stderr lines are JSON;
#   the management API (M5 F6) needs the token and answers /calls, /media, /config, /reload;
#   SIGHUP never ends a process (service review V3).
import json, os, subprocess, sys, time, urllib.request, urllib.error
TOKEN = "smoke-admin-t0k"

M, ADM, MADM, SIG = "127.0.0.1:7079", "127.0.0.1:9201", "127.0.0.1:9202", 5201
ok = True

def check(name, good):
    global ok
    print(("PASS " if good else "FAIL ") + name)
    ok &= good

def refused(args, words):
    p = subprocess.run(args, capture_output=True, text=True, timeout=10)
    return p.returncode == 2 and all(w in p.stderr for w in words), p.returncode, p.stderr.strip()[:120]

def http(addr, path, method="GET", token=None):
    r = urllib.request.Request("http://%s%s" % (addr, path), method=method)
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=2) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def wait(addr, path, pred, secs=6):
    end = time.time() + secs
    while time.time() < end:
        try:
            c, b = http(addr, path)
            if pred(c, b):
                return c, b
        except OSError:
            pass
        time.sleep(0.2)
    return http(addr, path)

# start checks (security review S3, service review V2, V4, V9)
for name, args, words in [
    ("vbgw: non-loopback -listen without -trusted-peers", ["./vbgw", "-listen", "0.0.0.0:5299", "-media", M], ["-trusted-peers"]),
    ("vbgw: -agent name without -dns", ["./vbgw", "-agent", "sip:{user}@agents.example.com", "-media", M], ["-dns"]),
    ("vbgw: bad -dns", ["./vbgw", "-dns", "1.2.3", "-media", M], ["-dns"]),
    ("vbgw: -shards 0", ["./vbgw", "-shards", "0", "-media", M], ["-shards"]),
    ("vbgw: unknown -log", ["./vbgw", "-log", "bogus", "-media", M], ["-log"]),
    ("vbgw-media: -media-ip 0.0.0.0", ["./vbgw-media", "-listen", M, "-media-ip", "0.0.0.0"], ["-media-ip"]),
    ("vbgw-media: -media-ip not on this host", ["./vbgw-media", "-listen", M, "-media-ip", "192.0.2.123"], ["-media-ip"]),
    ("sipproxy: bad -trusted-peers", ["./sipproxy", "-trusted-peers", "10.0.0.0/33"], ["-trusted-peers"]),
    # service review V10
    ("vbgw: -cdr-max-mb 0", ["./vbgw", "-cdr-max-mb", "0", "-media", M], ["-cdr-max-mb"]),
    ("vbgw: -cdr-max-age -1s", ["./vbgw", "-cdr-max-age", "-1s", "-media", M], ["-cdr-max-age"]),
    ("vbgw: -cdr-hook ftp", ["./vbgw", "-cdr-hook", "ftp://x/y", "-media", M], ["-cdr-hook"]),
    ("vbgw: -admin bogus", ["./vbgw", "-admin", "bogus", "-media", M], ["-admin"]),
    ("vbgw: -tls-cert-warn -5h", ["./vbgw", "-tls-cert-warn", "-5h", "-media", M], ["-tls-cert-warn"]),
    ("vbgw-media: -admin bogus", ["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-admin", "bogus"], ["-admin"]),
    ("vbgw-media: -bot-rate 11025", ["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-bot-rate", "11025"], ["-bot-rate"]),
    # DTL-001, DTL-009, DTL-021
    ("vbgw: -dtls bogus", ["./vbgw", "-dtls", "bogus", "-media", M], ["-dtls"]),
    ("vbgw-media: -dtls-timeout 0", ["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-dtls-timeout", "0s"], ["-dtls-timeout"]),
    ("vbgw-media: -dtls-max-handshakes 0", ["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-dtls-max-handshakes", "0"], ["-dtls-max-handshakes"]),
    ("sipproxy: -admin bogus", ["./sipproxy", "-admin", "bogus"], ["-admin"]),
]:
    good, code, err = refused(args, words)
    check("%s -> exit %d (%s)" % (name, code, err), good)

# vbgw-media admin, vbgw /readyz following the media drain, POST /drain
med = subprocess.Popen(["./vbgw-media", "-listen", M, "-media-ip", "127.0.0.1", "-rtp-min", "46800", "-rtp-max", "46819", "-admin", MADM, "-drain", "0"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
gw = None
try:
    c, b = wait(MADM, "/readyz", lambda c, b: c == 200)
    check("vbgw-media /readyz 200 (%d)" % c, c == 200)
    c, b = http(MADM, "/metrics")
    check("vbgw-media /metrics has vbgw_media_calls and vbgw_bot_auth_failed_total", c == 200 and "vbgw_media_calls" in b and "vbgw_bot_auth_failed_total" in b)
    gw = subprocess.Popen(["./vbgw", "-listen", "127.0.0.1:%d" % SIG, "-media", M, "-admin", ADM, "-drain", "2s"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=dict(os.environ, VBGW_ADMIN_TOKEN=TOKEN))
    c, b = wait(ADM, "/readyz", lambda c, b: c == 200)
    check("vbgw /readyz 200 (%d %s)" % (c, b.strip()), c == 200)
    c, b = http(ADM, "/metrics")
    check("vbgw /metrics: mctl RTT histogram and resolve counters",
          "vbgw_mctl_rtt_seconds_bucket" in b and "vbgw_mctl_rtt_seconds_count" in b and "sip_resolve_total" in b)
    # (/readyz following the media process's drain and limit is b2b.TestPoolAccepting)
    # management API (ADM-001, 003, 005..007)
    c, b = http(ADM, "/calls")
    check("vbgw GET /calls without the token -> 401 (%d)" % c, c == 401)
    c, b = http(ADM, "/calls", token=TOKEN)
    check("vbgw GET /calls -> 200, no calls (%d %s)" % (c, b.strip()[:60]), c == 200 and json.loads(b)["calls"] == [])
    c, b = http(ADM, "/calls/nope@x", "DELETE", TOKEN)
    check("vbgw DELETE /calls/unknown -> 404 (%d)" % c, c == 404)
    c, b = http(ADM, "/media", token=TOKEN)
    check("vbgw GET /media: the process is up (%d %s)" % (c, b.strip()[:80]), c == 200 and json.loads(b)[0]["up"] is True)
    c, b = http(ADM, "/config", token=TOKEN)
    check("vbgw GET /config: flags, no token (%d)" % c, c == 200 and json.loads(b)["listen"] == "127.0.0.1:%d" % SIG and TOKEN not in b)
    # SIGHUP with nothing to reload is not an exit (service review V3)
    import signal
    gw.send_signal(signal.SIGHUP); med.send_signal(signal.SIGHUP)
    time.sleep(0.5)
    check("SIGHUP with nothing to reload: vbgw and vbgw-media still run (%s %s)" % (gw.poll(), med.poll()), gw.poll() is None and med.poll() is None)
    c, b = http(ADM, "/reload", "POST", TOKEN)
    check("vbgw POST /reload with nothing to reload -> 200 (%d %s)" % (c, b.strip()), c == 200)
    c, b = http(ADM, "/drain", "POST")
    check("vbgw POST /drain without the token -> 401 (%d)" % c, c == 401)
    c, b = http(ADM, "/drain", "GET", TOKEN)
    check("vbgw GET /drain -> 405 (%d)" % c, c == 405)
    c, b = http(ADM, "/drain", "POST", TOKEN)
    check("vbgw POST /drain -> 202 (%d)" % c, c == 202)
    c, b = wait(ADM, "/readyz", lambda c, b: c == 503, 3)
    check("vbgw /readyz after POST /drain: 503 draining (%d %s)" % (c, b.strip()), c == 503 and "draining" in b)
    try:
        gw.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    check("vbgw ended after the drain (exit %s)" % gw.returncode, gw.returncode == 0)
    err = gw.stderr.read()
    lines = [l for l in err.splitlines() if l.strip()]
    js = 0
    for l in lines:
        try:
            json.loads(l); js += 1
        except ValueError:
            print("  not JSON:", l[:100])
    check("vbgw stderr is JSON lines (%d of %d) with 'vbgw listening' and 'drain over'" % (js, len(lines)),
          js == len(lines) and "vbgw listening" in err and "drain over" in err)
finally:
    for p in (gw, med):
        if p and p.poll() is None:
            p.kill()
sys.exit(0 if ok else 1)
