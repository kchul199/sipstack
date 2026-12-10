# The example bundles of deploy/examples (PKG-007): each starts as written.
# The env files are taken as they are, with only the host-specific parts
# rewritten for this host: 192.0.2.x becomes 127.0.0.1, /etc/sipstack and
# /var/lib/sipstack a temporary directory, and the ports move to a range of
# their own. vbgw-media and vbgw start from ARGS with the other variables of
# the file in their environment; /readyz must answer 200 (the register
# example: /healthz 200 and /readyz 503 for want of a registrar, REG-019).
# The bot example also takes one call with RTP.
# Needs ./vbgw ./vbgw-media ./botengine ./mkcert ./sipsim in the current directory.
import json, os, re, shlex, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error

EX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "deploy", "examples")
ok = True
failed_here = False  # a check of the example being run failed


def check(name, good, detail=""):
    global ok, failed_here
    print(("PASS " if good else "FAIL ") + name + (" (%s)" % detail if detail else ""))
    ok = ok and good
    failed_here = failed_here or not good


def env_file(path):
    out = {}
    for line in open(path):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def rewrite(s, d, base):
    ports = {"5060": base, "5061": base + 1, "5062": base + 2, "7070": base + 3, "9090": base + 4, "9091": base + 5, "8080": base + 6}
    s = re.sub(r":(5060|5061|5062|7070|9090|9091|8080)\b", lambda m: ":%d" % ports[m.group(1)], s)
    s = s.replace("192.0.2.0/24", "127.0.0.0/8")
    s = re.sub(r"192\.0\.2\.\d+", "127.0.0.1", s)
    s = s.replace("-rtp-min 20000 -rtp-max 29999", "-rtp-min %d -rtp-max %d" % (base * 10, base * 10 + 99))
    return s.replace("/etc/sipstack", d + "/etc").replace("/var/lib/sipstack", d + "/var"), ports


def http(addr, path):
    try:
        with urllib.request.urlopen("http://%s%s" % (addr, path), timeout=1) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except OSError as e:
        return 0, str(e)


def wait(addr, path, want, secs=8):
    end = time.time() + secs
    got = (0, "")
    while time.time() < end:
        got = http(addr, path)
        if got[0] == want:
            break
        time.sleep(0.2)
    return got


def start(argv, extra, log):
    env = dict(os.environ)
    env.update(extra)
    return subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)


def run(name, i):
    global failed_here
    failed_here = False
    d = tempfile.mkdtemp(prefix="ex-" + name + "-")
    procs = []
    try:
        os.makedirs(d + "/etc/tls")
        for sub in ("cdr", "recordings"):
            os.makedirs(d + "/var/" + sub)
        base = 5400 + 10 * i
        for f in os.listdir(os.path.join(EX, name)):
            if not f.endswith(".env"):
                txt, _ = rewrite(open(os.path.join(EX, name, f)).read(), d, base)
                open(d + "/etc/" + f, "w").write(txt)
        if name in ("tls-srtp", "browser"):
            subprocess.run(["./mkcert", "-dir", d + "/etc/tls", "-ca"], check=True, capture_output=True)
            subprocess.run(["./mkcert", "-dir", d + "/etc/tls", "-name", "server", "-san", "127.0.0.1,localhost"], check=True, capture_output=True)
        envs = {}
        for f in ("vbgw-media.env", "vbgw.env"):
            e = env_file(os.path.join(EX, name, f))
            args, ports = rewrite(e.pop("ARGS"), d, base)
            envs[f] = (shlex.split(args), e)
        log = open(d + "/log", "w")
        if "-bot" in envs["vbgw-media.env"][0]:
            tok = envs["vbgw-media.env"][1].get("VBGW_BOT_TOKEN", "")
            procs.append(start(["./botengine", "-ws", "127.0.0.1:%d" % ports["8080"], "-grpc", "", "-token", tok], {}, log))
            time.sleep(0.3)
        args, e = envs["vbgw-media.env"]
        procs.append(start(["./vbgw-media"] + args + ["-drain", "0"], e, log))
        madm = "127.0.0.1:%d" % ports["9091"]
        check(name + ": vbgw-media /readyz", wait(madm, "/readyz", 200)[0] == 200)
        args, e = envs["vbgw.env"]
        procs.append(start(["./vbgw"] + args + ["-drain", "0"], e, log))
        adm = "127.0.0.1:%d" % ports["9090"]
        if name == "register":
            check(name + ": vbgw /healthz", wait(adm, "/healthz", 200)[0] == 200)
            code, body = wait(adm, "/readyz", 503)
            check(name + ": vbgw /readyz waits for the registration", code == 503 and "registration" in body, body.strip())
        else:
            code, body = wait(adm, "/readyz", 200)
            check(name + ": vbgw /readyz", code == 200, body.strip())
        if name == "bot":
            r = subprocess.run(["./sipsim", "-target", "127.0.0.1:%d" % ports["5060"], "-scenario", "call", "-calls", "1", "-cps", "1",
                                "-hold", "1s", "-duration", "3s", "-rtp"], capture_output=True, text=True, timeout=30)
            last = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {}
            check(name + ": a call with RTP", last.get("ok", 0) >= 1 and last.get("failed") == 0 and last.get("rtp_silent") == 0,
                  str({k: last.get(k) for k in ("started", "ok", "failed", "timeouts", "rtp_rx")}))
        alive = all(p.poll() is None for p in procs)
        check(name + ": processes still up", alive)
        if failed_here:
            log.flush()
            print("--- %s log (last lines) ---" % name)
            sys.stdout.write("".join(open(d + "/log").readlines()[-15:]))
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(d, ignore_errors=True)


for i, name in enumerate(sorted(os.listdir(EX))):
    run(name, i)
sys.exit(0 if ok else 1)
