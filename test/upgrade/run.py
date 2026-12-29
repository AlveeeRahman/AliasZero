#!/usr/bin/python3 -I
"""Runs an old and a new AliasZero program on one database, one after the
other, the way an upgrade and a rollback do, and sends real mail through both.

    test/upgrade/run.py OLD NEW

Everything stays on this machine: the mail goes to a mail server inside this
script, and the settings, keys and database are new ones in a temporary folder.
"""
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

old, new = map(os.path.abspath, sys.argv[1:3])
tmp = tempfile.mkdtemp(prefix="aliaszero-upgrade-")
box = []  # what the mail server received
bad = []


def check(ok, what):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        bad.append(what)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def smtp_server():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem"], check=True, stderr=subprocess.DEVNULL)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp + "/c.pem", tmp + "/k.pem")
    ls = socket.create_server(("127.0.0.1", 0), backlog=50)

    def talk(c):
        f = c.makefile("rwb")

        def say(s):
            f.write(s.encode() + b"\r\n")
            f.flush()
        say("220 localhost ESMTP")
        while line := f.readline():
            v = line.strip().upper()
            if v.startswith(b"EHLO"):
                say("250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n250 STARTTLS")
            elif v == b"STARTTLS":
                say("220 go")
                c = ctx.wrap_socket(c, server_side=True)
                f = c.makefile("rwb")
            elif v.startswith(b"AUTH"):
                say("235 ok")
            elif v == b"DATA":
                say("354 go")
                m = []
                while (x := f.readline()) != b".\r\n":
                    m.append(x[1:] if x.startswith(b"..") else x)
                box.append(b"".join(m))
                say("250 taken")
            elif v == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")

    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=lambda: quiet(talk, c), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls.getsockname()[1]


def quiet(f, *a):
    try:
        f(*a)
    except (OSError, ValueError):
        pass


secret = secrets.token_hex(32)
web = port()
env = {
    "PATH": os.environ["PATH"], "SSL_CERT_FILE": tmp + "/c.pem", "ALIASZERO_SECRET": secret, "ALIASZERO_DOMAIN": "example.com",
    "ALIASZERO_ALIASES": "Example Support <support@example.com>", "ALIASZERO_OWNERS": "me@owner.example", "ALIASZERO_SMTP_HOST": "localhost",
    "ALIASZERO_SMTP_PORT": str(smtp_server()), "ALIASZERO_SMTP_USERNAME": "u", "ALIASZERO_SMTP_PASSWORD": "p", "ALIASZERO_DB_PATH": tmp + "/a.db",
    "ALIASZERO_DATA_KEY_FILE": tmp + "/data.key", "ALIASZERO_LISTEN": f"127.0.0.1:{web}", "ALIASZERO_SEND": "relay", "ALIASZERO_RATE_PER_HOUR": "0",
    "ALIASZERO_DOMAIN_RATE_PER_HOUR": "0", "ALIASZERO_DMARC_FAIL_RATE_PER_HOUR": "0", "ALIASZERO_DAILY_SEND_LIMIT": "0",
}


# The commands read a settings file, by default the one of a real install. They
# get one of their own here, so this never touches a running AliasZero.
with open(tmp + "/env", "w") as f:
    f.writelines(f"{k}={v}\n" for k, v in env.items() if k.startswith("ALIASZERO_"))


def held(program):
    return subprocess.run([program, "held", "--env", tmp + "/env"], env=env, capture_output=True, text=True)


class Run:
    def __init__(self, program, **more):
        self.log = open(tmp + "/log", "ab")
        self.p = subprocess.Popen([program, "serve"], env={**env, **more}, stdout=self.log, stderr=self.log, cwd=tmp)
        for _ in range(100):
            if self.healthy():
                return
            time.sleep(0.1)
        print(open(tmp + "/log").read()[-3000:])
        raise SystemExit("the program did not start")

    def healthy(self):
        try:
            c = http.client.HTTPConnection("127.0.0.1", web, timeout=3)
            c.request("GET", "/healthz")
            return c.getresponse().status == 200
        except OSError:
            return False

    def memory(self):
        for line in open(f"/proc/{self.p.pid}/status"):
            if line.startswith("VmHWM"):
                return int(line.split()[1]) // 1024

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        return self.p.wait(30) == 0


def send(raw, sender="jeff@customer.example"):
    ts = str(int(time.time()))
    to = "support@example.com"
    sig = hmac.new(secret.encode(), f"{ts}\n{sender}\n{to}\n{hashlib.sha256(raw).hexdigest()}".encode(), hashlib.sha256).hexdigest()
    c = http.client.HTTPConnection("127.0.0.1", web, timeout=300)
    head = {"X-AliasZero-Timestamp": ts, "X-AliasZero-From": sender, "X-AliasZero-To": to, "X-AliasZero-Signature": sig, "Content-Type": "message/rfc822"}
    try:
        c.request("POST", "/inbound", raw, head)
    except (BrokenPipeError, ConnectionResetError):
        pass  # it answers before it has read all of a mail it has no room for
    try:
        r = c.getresponse()
    except (OSError, http.client.HTTPException):
        return 503, "busy"
    return r.status, r.read().decode()


def burst():
    """24 mails at once, 8 of them large. A 503 means try again, which a real mail server does too."""
    at = len(box)

    def one(k):
        raw = fresh(raws[k])
        for _ in range(100):
            st, _ = send(raw)
            if st != 503:
                return st
            time.sleep(0.3)
        return 503
    t = time.time()
    with concurrent.futures.ThreadPoolExecutor(12) as ex:
        got = list(ex.map(one, ["large", "plain", "html"] * 8))
    return got == [200] * 24 and len(box) - at == 24, time.time() - t


n = 0


def mail(kind, mid=None):
    global n
    n += 1
    head = f"From: Jeff Moss <jeff@customer.example>\r\nTo: support@example.com\r\nSubject: Question {kind}\r\nMessage-ID: <{mid or 'm%d' % n}@customer.example>\r\nDate: Mon, 28 Dec 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"

    def attach(name, data):
        return head + 'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello <b>there</b></p><script>x()</script>\r\n--b1\r\nContent-Type: application/octet-stream; name="' + name + '"\r\nContent-Disposition: attachment; filename="' + name + '"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + base64.encodebytes(data).decode().replace("\n", "\r\n") + "--b1--\r\n"
    return {
        "plain": lambda: head + "Content-Type: text/plain; charset=utf-8\r\n\r\nHello, do you ship to Bangladesh?\r\n",
        "html": lambda: attach("notes.txt", b"one, two\n"),
        "program": lambda: attach("run.bat", b"echo hello\n"),
        "large": lambda: attach("photos.bin", os.urandom(14 << 20)),
        "broken": lambda: head + 'Content-Type: multipart/mixed; x=y\r\n\r\n--b\r\n\r\nHello\r\n',
    }[kind]().encode()


def body(m):
    return m.split(b"\r\n\r\n", 1)[1]


def header(m, name):
    r = re.search(rb"(?im)^" + name.encode() + rb": *(.*(?:\r\n[ \t].*)*)", m.split(b"\r\n\r\n", 1)[0])
    return r.group(1).decode() if r else ""


def through(raw):
    at = len(box)
    st, ans = send(raw)
    return st, ans, box[at] if len(box) > at else b""


kinds = ["plain", "html", "program", "large", "broken"]
raws = {k: mail(k) for k in kinds}
fresh = lambda raw: re.sub(rb"<m\d+@", b"<m" + secrets.token_hex(6).encode() + b"@", raw, count=1)
try:
    a = Run(old)
    before = {k: through(raws[k]) for k in kinds}
    check(all(v[0] == 200 and v[2] for v in before.values()), "the old version forwards five kinds of mail")
    _, was = burst()
    was_memory = a.memory()
    check(a.stop(), "the old version stops cleanly")

    a = Run(new)
    after = {k: through(fresh(raws[k])) for k in kinds}
    check(all(body(before[k][2]) == body(after[k][2]) for k in kinds), "the new version with its old settings forwards the same bytes")
    names = lambda m: [x.split(b":")[0].lower() for x in m.split(b"\r\n\r\n", 1)[0].split(b"\r\n") if x[:1] not in b" \t"]
    check(all(names(before[k][2]) == names(after[k][2]) for k in kinds), "and the same header fields in the same order")
    check("dropped" in send(raws["plain"])[1], "a mail the old version took is still known as a duplicate")
    a.stop()

    a = Run(new, ALIASZERO_SHIELD="watch")
    w = {k: through(fresh(raws[k])) for k in kinds}
    check(all(body(before[k][2]) == body(w[k][2]) for k in kinds), "watch: the same bytes again")
    check(all(header(w[k][2], "X-AliasZero-Shield").startswith("watching") for k in kinds), "watch: every mail says what the shield saw")
    h = held(new)
    check(h.returncode == 0 and "shield" not in h.stdout, "watch: no mail was kept back")
    all_came, took = burst()
    check(all_came, f"watch: 24 mails at once, 8 of them large, all arrive once, in {took:.1f} s (the old version took {was:.1f} s)")
    check(a.healthy(), f"watch: still healthy. The service used at most {a.memory()} MB, the old version {was_memory} MB")
    a.stop()

    a = Run(new, ALIASZERO_SHIELD="on")
    o = {k: through(fresh(raws[k])) for k in kinds}
    check(all(v[0] == 200 and v[2] for v in o.values()), "on: all five arrive")
    check(b"<script" not in o["html"][2] and b"run.bat" not in body(o["program"][2]).split(b"[AliasZero]")[0] and b"echo" not in o["program"][2], "on: the script and the program are gone")
    check(held(new).stdout.count("shield") >= 2, "on: the originals are kept")
    check(a.stop(), "the new version stops cleanly")

    a = Run(old)
    st, _, m = through(fresh(raws["html"]))
    check(st == 200 and body(m) == body(before["html"][2]), "rollback: the old version runs on the new database and forwards mail as before")
    check("dropped" in send(raws["plain"])[1], "rollback: it still knows the earlier mails")
    check(held(old).returncode == 0, "rollback: its commands work on the new database")
    check(a.stop(), "rollback: it stops cleanly")

    a = Run(new, ALIASZERO_SHIELD="watch")
    check(through(fresh(raws["plain"]))[0] == 200, "and the new version starts again after that")
    a.stop()
    log = open(tmp + "/log").read()
    check(not re.search(r"panic|fatal error|DATA RACE|ALARM|database is locked", log), "no crash, alarm or lock in the log")
finally:
    subprocess.run(["true"])
    if bad:
        print("log:", tmp + "/log")
    else:
        shutil.rmtree(tmp)
print("\n%s" % ("%d checks failed" % len(bad) if bad else "all checks passed"))
sys.exit(bool(bad))
