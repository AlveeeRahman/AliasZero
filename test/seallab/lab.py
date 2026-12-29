"""Driver for the sealed lab. Imported by the scenario scripts."""
import glob, os, re, secrets, shutil, subprocess, time
HERE = os.path.dirname(os.path.abspath(__file__))
L = os.environ.get("LAB", "/tmp/seallab/run")
BIN = os.environ.get("BIN", "/tmp/seallab/bin")
IP = {"A": "11.0.0.1", "B": "11.0.0.2"}
DOM = {"A": "example.net", "B": "example.org"}
SECRET = L + "/secret"
results = []

def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    results.append((bool(ok), what))
    return ok

def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, **k)

def env_for(n, extra=None):
    d = DOM[n]
    other = DOM["B" if n == "A" else "A"]
    e = {
        "ALIASZERO_SECRET": open(SECRET).read().strip(),
        "ALIASZERO_SMTP_HOST": "127.0.0.1", "ALIASZERO_SMTP_PORT": "2525", "ALIASZERO_SMTP_PQ": "require",
        "ALIASZERO_OWNERS": "boss@inbox.example", "ALIASZERO_LISTEN": "127.0.0.1:8090",
        "SSL_CERT_FILE": L + "/ca.pem",
        "ALIASZERO_DOMAIN": d,
        "ALIASZERO_DB_PATH": f"{L}/{n}/aliaszero.db",
        "ALIASZERO_DATA_KEY_FILE": f"{L}/{n}/data.key",
        "ALIASZERO_LINE": "prefer", "ALIASZERO_LINE_KEY": f"{L}/{n}/line.key",
        "ALIASZERO_LINE_LISTEN": f"{IP[n]}:7443",
        "ALIASZERO_PIPE": "on", "ALIASZERO_PIPE_DIR": f"{L}/{n}/pipe",
        "ALIASZERO_RATE_PER_HOUR": "0", "ALIASZERO_DOMAIN_RATE_PER_HOUR": "0",
        "ALIASZERO_DMARC_FAIL_RATE_PER_HOUR": "0", "ALIASZERO_DAILY_SEND_LIMIT": "0",
    }
    if n == "A":
        e["ALIASZERO_ALIASES"] = "support@example.net;team@example.net"
        e["ALIASZERO_ALIAS_INBOXES"] = "support@example.net=desk@example.org; team@example.net=team-desk@inbox.example"
    else:
        e["ALIASZERO_ALIASES"] = "desk@example.org;help@example.org"
        e["ALIASZERO_ALIAS_INBOXES"] = "desk@example.org=desk-staff@inbox.example; help@example.org=team@example.net"
    e.update(extra or {})
    return e

def write_env(n, e):
    os.makedirs(f"{L}/{n}", exist_ok=True)
    with open(f"{L}/{n}/env", "w") as f:
        for k, v in e.items():
            if k.startswith("ALIASZERO_"):
                f.write(f"{k}={v}\n")

procs = {}
def start(n, binary, extra=None):
    stop(n)
    e = env_for(n, extra)
    write_env(n, e)
    lf = open(f"{L}/az{n}.log", "ab")
    lf.write(f"\n===== start {binary} {time.strftime('%H:%M:%S')} =====\n".encode()); lf.flush()
    env = {"PATH": "/usr/bin:/bin", **e}
    p = subprocess.Popen(["ip", "netns", "exec", n, f"{BIN}/{binary}", "serve"], env=env, stdout=lf, stderr=lf)
    procs[n] = p
    for _ in range(100):
        r = sh("ip", "netns", "exec", n, "python3", "-c", "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8090/healthz',timeout=2).status)")
        if r.stdout.strip() == "200":
            time.sleep(0.3)
            if p.poll() is not None:
                raise SystemExit(f"{n}: {binary} exited, another server holds the port")
            v = sh("ip", "netns", "exec", n, "python3", "-c", "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8090/healthz',timeout=2).read().decode())").stdout
            want = sh(f"{BIN}/{binary}", "version").stdout.strip()
            if "version=" + want not in log(n)[-4000:]:
                raise SystemExit(f"{n}: the log does not show {binary} ({want}) running")
            return p
        time.sleep(0.1)
    print(open(f"{L}/az{n}.log").read()[-3000:])
    raise SystemExit(f"{n} did not start")

def stop(n):
    p = procs.pop(n, None)
    if p and p.poll() is None:
        p.terminate()
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
    return p.returncode if p else None

def setup_keys(n, binary):
    e = env_for(n)
    write_env(n, e)
    r = sh(f"{BIN}/{binary}", "pipe", "setup", "--env", f"{L}/{n}/env", "--line-host", "line." + DOM[n])
    if r.returncode:
        print(r.stdout, r.stderr)
        raise SystemExit("pipe setup failed")

def tlsa(n):
    hexv, pin = sh(f"{BIN}/seallab", "tlsa", f"{L}/{n}/line.key").stdout.split()
    return hexv, pin

def write_zone(tlsa_for=("A", "B"), txt_for=("A", "B")):
    lines = []
    for n in "AB":
        d = DOM[n]
        lines += [f"{d} NONE x", f"aliaszero.{d} A {IP[n]}", f"line.{d} A {IP[n]}",
                  f"_aliaszero-line._udp.{d} SRV 0 0 7443 line.{d}"]
        if n in txt_for:
            pol = f"{L}/{n}/pipe/policy/{d}.txt"
            lines.append(f"_aliaszero.{d} TXT " + sh(f"{BIN}/seallab", "signal", pol).stdout.strip())
        if n in tlsa_for:
            lines.append(f"_7443._udp.line.{d} TLSA 3 1 1 {tlsa(n)[0]}")
    lines += ["inbox.example NONE x", "customer.example NONE x", "example.com NONE x"]
    open(L + "/zone", "w").write("\n".join(lines) + "\n")

def ctl(n, text=""):
    open(f"{L}/ctl{n}", "w").write(text)

def post(n, frm, to, raw):
    p = f"{L}/post-{secrets.token_hex(4)}.eml"
    open(p, "wb").write(raw)
    r = sh("ip", "netns", "exec", n, "python3", HERE + "/send.py", SECRET, frm, to, p)
    os.remove(p)
    out = r.stdout.strip() or r.stderr.strip()
    code = int(out.split()[0]) if out[:3].isdigit() else 0
    return code, out

def sink(n):
    return sorted(glob.glob(f"{L}/sink{n}/*.eml"))

def wait_sink(n, before, token, secs=40):
    end = time.time() + secs
    while time.time() < end:
        for f in sink(n)[before:]:
            b = open(f, "rb").read()
            if token.encode() in b:
                return f, b
        time.sleep(0.25)
    return None, b""

def log(n):
    return open(f"{L}/az{n}.log", errors="replace").read()

def logmark(n):
    return len(log(n))

def logsince(n, mark):
    return log(n)[mark:]

def mail(frm, to, subject, token, extra_head=""):
    return (f"From: Jeff Moss <{frm}>\r\nTo: {to}\r\nSubject: {subject}\r\nMessage-ID: <{secrets.token_hex(8)}@{frm.split('@')[1]}>\r\n"
            f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\r\nMIME-Version: 1.0\r\n{extra_head}"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\nHello, token {token}.\r\n").encode()

def reset():
    for n in "AB":
        stop(n)
    sh("pkill", "-f", BIN + "/az-")
    time.sleep(0.3)
    for n in "AB":
        shutil.rmtree(f"{L}/{n}", ignore_errors=True)
        for f in sink(n):
            os.remove(f)
        ctl(n)
        open(f"{L}/az{n}.log", "w").close()
    if not os.path.exists(SECRET):
        open(SECRET, "w").write(secrets.token_hex(32))

def summary():
    bad = [w for ok, w in results if not ok]
    print(f"\n{len(results)-len(bad)}/{len(results)} checks passed")
    for w in bad:
        print("  FAIL", w)
    return bad
