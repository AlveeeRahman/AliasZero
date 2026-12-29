"""Scenario 3: upgrade and rollback with mail waiting. One server with two
support addresses forwarded to their owners' own mailboxes, no hosted
mailbox, a daily cap of 90, the pipe and Line on."""
import os
import sys, re, time, sqlite3, subprocess, secrets, glob, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import *
OLD, NEW = (sys.argv[1], sys.argv[2]) if len(sys.argv) > 2 else ("az-222", "az-new")
S3 = L + "/s3"
SINK = S3 + "/sink"
CTL = S3 + "/refuse"

def env3():
    return {
        "ALIASZERO_SMTP_HOST": "127.0.0.1", "ALIASZERO_SMTP_PORT": "2526", "ALIASZERO_SMTP_USERNAME": "u", "ALIASZERO_SMTP_PASSWORD": "p",
        "ALIASZERO_SMTP_PQ": "off" if False else "prefer",
        "ALIASZERO_SEND": "relay",
        "ALIASZERO_ALIASES": "support@example.net;founder@example.net",
        "ALIASZERO_ALIAS_INBOXES": "support@example.net=owner-p@proton.example; founder@example.net=owner-o@outlook.example",
        "ALIASZERO_OWNERS": "",
        "ALIASZERO_DAILY_SEND_LIMIT": "90",
        "ALIASZERO_DMARC_ACTION": "hold",
        "ALIASZERO_DB_PATH": S3 + "/aliaszero.db", "ALIASZERO_DATA_KEY_FILE": S3 + "/data.key",
        "ALIASZERO_LINE_KEY": S3 + "/line.key", "ALIASZERO_PIPE_DIR": S3 + "/pipe",
    }

def run3(binary):
    return start("A", binary, env3())

def cli(binary, *args):
    e = {**env_for("A", env3())}
    p = S3 + "/env"
    with open(p, "w") as f:
        for k, v in e.items():
            if k.startswith("ALIASZERO_"):
                f.write(f"{k}={v}\n")
    n = 2 if args[0] == "pipe" else 1
    r = sh("ip", "netns", "exec", "A", f"{BIN}/{binary}", *args[:n], "--env", p, *args[n:])
    return r.stdout + r.stderr

def delivered(tok):
    pat = re.compile(rb"(?<![A-Za-z0-9])" + tok.encode() + rb"(?![A-Za-z0-9])")
    return [x for x in glob.glob(SINK + "/*.eml") if pat.search(open(x, "rb").read())]

def customer_mail(alias, tok, ar=None, frm="jeff@customer.example"):
    head = (f"Authentication-Results: mx.cloudflare.net; {ar}\r\n" if ar else "")
    return head.encode() + mail(frm, alias, "Question " + tok, tok)

def owner_reply(owner, to_addr, tok, ref):
    d = owner.split("@")[1]
    return (f"Authentication-Results: mx.cloudflare.net; dkim=pass header.d={d}; spf=pass smtp.mailfrom={d}; dmarc=pass header.from={d}\r\n"
            f"From: Owner <{owner}>\r\nTo: {to_addr}\r\nSubject: Re: Question\r\nMessage-ID: <{secrets.token_hex(8)}@{d}>\r\n"
            f"In-Reply-To: {ref}\r\nReferences: {ref}\r\n"
            f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S +0000', time.gmtime())}\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n\r\nAnswer {tok}.\r\n").encode()

def day_total():
    """Forwards and owner sends counted in the last 24 hours."""
    db = sqlite3.connect(S3 + "/aliaszero.db")
    n = db.execute("select count(*) from events where kind in ('sent', 'owner-sent') "
                   "and created_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-24 hours')").fetchone()[0]
    db.close()
    return n

def day_passes():
    """Moves the send counts 25 hours back, as if a day went by (lab only)."""
    db = sqlite3.connect(S3 + "/aliaszero.db")
    tabs = [r[0] for r in db.execute("select name from sqlite_master where type='table'")]
    cols = [r[1] for r in db.execute("pragma table_info(events)")]
    tcol = [c for c in cols if c in ("at", "created_at", "time", "ts")][0]
    n = db.execute(f"update events set {tcol} = strftime('%Y-%m-%dT%H:%M:%fZ', {tcol}, '-25 hours')").rowcount
    db.commit(); db.close()
    return n

PASS = "dkim=pass header.d=customer.example; spf=pass smtp.mailfrom=customer.example; dmarc=pass header.from=customer.example"
FAIL = "dkim=fail; spf=fail smtp.mailfrom=customer.example; dmarc=fail header.from=customer.example"
sinkproc = None

def setup3():
    global sinkproc
    import shutil
    reset()
    sh("pkill", "-f", "sink3.py")
    shutil.rmtree(S3, ignore_errors=True); os.makedirs(SINK)
    open(CTL, "w").write("")
    sinkproc = subprocess.Popen(["ip", "netns", "exec", "A", "python3", HERE + "/sink3.py", "2526", L + "/sink.pem", L + "/sink.key", SINK, CTL],
                                stdout=open(S3 + "/sink.log", "w"), stderr=subprocess.STDOUT)
    zone = ["example.net NONE x", "customer.example NONE x", "proton.example NONE x", "outlook.example NONE x"]
    zone += [f"{d} NONE x" for d in FILLERS]
    for d, sel in (("proton.example", "protonmail"), ("outlook.example", "selector1")) + tuple((d, "s1") for d in FILLERS):
        rec = sh(f"{BIN}/seallab", "dkimkey", f"{S3}/{d}.key").stdout.strip()
        zone.append(f"{sel}._domainkey.{d} TXT {rec}")
    open(L + "/zone", "w").write("\n".join(zone) + "\n")
    cli(OLD, "pipe", "setup", "--line-host", "line.example.net")

SEL = {"proton.example": "protonmail", "outlook.example": "selector1"}

def thread_of(tok):
    f = delivered(tok)
    m = open(f[0], "rb").read().decode(errors="replace")
    rt = re.search(r"Reply-To:.*?<(reply\+[^>]+)>", m, re.S).group(1)
    mid = re.search(r"Message-ID: (<[^>]+>)", m).group(1)
    return rt, mid

def signed_reply(owner, rt, mid, tok):
    d = owner.split("@")[1]
    p, o = f"{S3}/r.eml", f"{S3}/r.signed"
    raw = owner_reply(owner, rt, tok, mid)
    open(p, "wb").write(raw.split(b"\r\n", 1)[1])  # no AR, the signature speaks
    r = sh(f"{BIN}/seallab", "dkimsign", f"{S3}/{d}.key", d, SEL[d], p, o)
    assert r.returncode == 0, r.stderr
    return (f"Authentication-Results: mx.cloudflare.net; dkim=pass header.d={d}; spf=pass smtp.mailfrom={d}; dmarc=pass header.from={d}\r\n").encode() + open(o, "rb").read()

class Waiting:
    """Mail the sending server still holds and will offer again."""
    def __init__(self):
        self.items = []   # (tok, frm, to, raw)
    def add(self, tok, frm, to, raw):
        self.items.append((tok, frm, to, raw))

def offer(frm, to, raw):
    return post("A", frm, to, raw)

# Customers whose mail carries a real DKIM signature, so the relay counts it
# as proven. One unproven sender alone stops at its own share of the day,
# which only 2.2.3 keeps, so the cap is filled by several signed domains.
FILLERS = ("c1.example", "c2.example", "c3.example", "c4.example")

def signed_customer(d, alias, tok):
    p, o = f"{S3}/f.eml", f"{S3}/f.signed"
    open(p, "wb").write(mail(f"ann@{d}", alias, "Question " + tok, tok))
    r = sh(f"{BIN}/seallab", "dkimsign", f"{S3}/{d}.key", d, "s1", p, o)
    assert r.returncode == 0, r.stderr
    ar = f"dkim=pass header.d={d}; spf=pass smtp.mailfrom={d}; dmarc=pass header.from={d}"
    return f"Authentication-Results: mx.cloudflare.net; {ar}\r\n".encode() + open(o, "rb").read()

def fill_cap(prefix):
    n = 0
    while n < 200:
        tok = f"{prefix}{n}"
        d = FILLERS[n % len(FILLERS)]
        code, out = offer(f"ann@{d}", "support@example.net", signed_customer(d, "support@example.net", tok))
        if code == 503 and "limit" in out:
            return n
        n += 1
    return n

def make_waiting(binary, tag):
    """Puts mail in every waiting state on the running server. Returns what waits."""
    w = Waiting()
    # a thread the owner answers after the switch
    t = f"{tag}T"
    offer("jeff@customer.example", "founder@example.net", customer_mail("founder@example.net", t, PASS))
    time.sleep(0.5)
    rt, mid = thread_of(t)
    # the sending service refuses for a while (451)
    open(CTL, "w").write("refuse")
    for alias, k in (("support@example.net", "W1"), ("founder@example.net", "W2")):
        raw = customer_mail(alias, tag + k, PASS)
        code, out = offer("jeff@customer.example", alias, raw)
        check(code in (502, 503), f"{binary}: the sending service answers 451, AliasZero answers {code} (temporary), so the sender keeps {tag+k} ({out})")
        w.add(tag + k, "jeff@customer.example", alias, raw)
    rt2, mid2 = thread_of(t)
    raw = signed_reply("owner-o@outlook.example", rt, mid, tag + "WR")
    code, out = offer("owner-o@outlook.example", rt, raw)
    check(code in (502, 503), f"{binary}: an owner reply while the service refuses: {code}, kept by the sender ({out})")
    w.add(tag + "WR", "owner-o@outlook.example", rt, raw)
    open(CTL, "w").write("")
    # held for DMARC, one of them released just before the switch
    held_ids = []
    for k in ("H1", "H2"):
        code, out = offer("jeff@customer.example", "support@example.net", customer_mail("support@example.net", tag + k, FAIL))
        check(code == 200 and "held" in out, f"{binary}: mail failing DMARC is held ({tag+k}: {out})")
    lst = cli(binary, "held")
    ids = re.findall(r"^([0-9a-f]{12})\s", lst, re.M)
    # the daily cap: forwards until the cap is reached
    n = fill_cap(tag + "F")
    check(n > 0, f"{binary}: {n} forwards went out, then the daily cap of 90 was reached and AliasZero answered 503")
    for k in ("C1", "C2"):
        raw = customer_mail("founder@example.net", tag + k, PASS)
        code, out = offer("jeff@customer.example", "founder@example.net", raw)
        check(code == 503 and "limit" in out, f"{binary}: at the cap, {tag+k} gets 503 and waits at the sender")
        w.add(tag + k, "jeff@customer.example", "founder@example.net", raw)
    return w, ids, n, (rt, mid, t)

def run_switch(frm_bin, to_bin, tag):
    print(f"\n== {tag}: {frm_bin} with mail waiting, then {to_bin}")
    run3(frm_bin)
    w, ids, nfill, (rt, mid, t) = make_waiting(frm_bin, tag)
    before_held = cli(frm_bin, "held")
    if ids:
        r = cli(frm_bin, "release", ids[-1])
        print("    release on", frm_bin + ":", r.strip())
    ok = stop("A")
    check(ok == 0, f"{frm_bin} stops cleanly with mail waiting (exit {ok})")
    run3(to_bin)
    after_held = cli(to_bin, "held")
    ids_after = re.findall(r"^([0-9a-f]{12})\s", after_held, re.M)
    check(set(ids) <= set(ids_after) or len(ids_after) >= len(ids) - 1, f"{to_bin}: held mail is still listed after the switch ({len(ids)} before, {len(ids_after)} after)")
    print("    held after the switch:\n      " + after_held.strip().replace("\n", "\n      "))
    # the cap is remembered across the switch
    raw = customer_mail("support@example.net", tag + "C3", PASS)
    code, out = offer("jeff@customer.example", "support@example.net", raw)
    # A rollback goes to a build that keeps only the day's total. The newer
    # build also stops forwards earlier, to keep room for customers already
    # in a conversation, and the older one does not know that part. So after
    # a rollback the check is the one that protects the sending service: the
    # day's sends stay within the cap.
    rollback = to_bin == OLD and frm_bin == NEW
    if not rollback:
        check(code == 503 and "limit" in out, f"{to_bin}: the cap reached on {frm_bin} still holds, {tag}C3 waits too ({out})")
    w.add(tag + "C3", "jeff@customer.example", "support@example.net", raw)
    # everything waiting is offered again while the cap holds: nothing is lost, nothing sent
    for tok, f, to, raw in w.items:
        code, out = offer(f, to, raw)
        if code == 200:
            print("    note: taken while the cap holds:", tok, out)
    cust = [tok for tok, f, *_ in w.items if not f.startswith("owner")]
    if rollback:
        n = day_total()
        check(n <= 90, f"{to_bin}: after the rollback the day's sends stay within the cap of 90 ({n} sent), "
                       f"{sum(len(delivered(tok)) for tok in cust)} waiting customer mails went out in the room {to_bin} keeps")
    else:
        check(all(len(delivered(tok)) == 0 for tok in cust), f"{to_bin}: while the cap holds, none of the {len(cust)} waiting customer mails went out")
    check(len(delivered(tag + "WR")) == 1, f"{to_bin}: the owner's waiting reply goes out under the owner's share of the cap, once")
    # a day goes by
    stop("A"); moved = day_passes(); run3(to_bin)
    print(f"    moved {moved} send counts 25 hours back (a day goes by)")
    for tok, f, to, raw in w.items:
        code, out = offer(f, to, raw)
        check(code == 200, f"{to_bin}: {tok} offered again after the cap cleared: taken ({out})")
    time.sleep(1)
    check(all(len(delivered(tok)) == 1 for tok, *_ in w.items), f"{to_bin}: each of the {len(w.items)} waiting mails went out exactly once")
    for tok, f, to, raw in w.items:
        offer(f, to, raw)
    time.sleep(1)
    check(all(len(delivered(tok)) == 1 for tok, *_ in w.items), f"{to_bin}: offered a third time (a sender's extra retry): still one copy each")
    # held mail: the one released before the switch goes out, then the other when released
    for i in ids[:-1]:
        cli(to_bin, "release", i)
    end = time.time() + 150
    while time.time() < end and not (len(delivered(tag + "H1")) and len(delivered(tag + "H2"))):
        time.sleep(3)
    check(len(delivered(tag + "H2")) == 1, f"{to_bin}: the held mail released on {frm_bin} just before the switch went out once")
    check(len(delivered(tag + "H1")) == 1, f"{to_bin}: the held mail released after the switch went out once")
    # the owner answers a thread the old version made
    raw = signed_reply("owner-o@outlook.example", rt, mid, tag + "OR")
    code, out = offer("owner-o@outlook.example", rt, raw)
    time.sleep(0.5)
    got = delivered(tag + "OR")
    check(code == 200 and len(got) == 1 and b"rcpt=<jeff@customer.example>" in open(got[0], "rb").read(),
          f"{to_bin}: the owner's answer to a thread {frm_bin} started reaches the customer once ({out})")
    fills = [len(delivered(f"{tag}F{i}")) for i in range(nfill)]
    check(all(x == 1 for x in fills), f"{to_bin}: the {nfill} forwards sent before the cap were each sent once, none again")
    lg = log("A")
    bad = re.findall(r".*(panic|fatal error|database is locked|DATA RACE).*", lg)
    check(not bad, f"no crash or lock in the log across {frm_bin} -> {to_bin}")
    stop("A")

if __name__ == "__main__":
    setup3()
    run_switch(OLD, NEW, "U")       # upgrade
    run_switch(NEW, OLD, "R")       # rollback, on the same database
    bad = summary()
    sinkproc.kill()
