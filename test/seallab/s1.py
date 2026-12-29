"""Scenario 1: two servers on the branch."""
import os
import sys, re, time, email
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import *
NEW = sys.argv[1] if len(sys.argv) > 1 else "az-new"
NEWB = sys.argv[2] if len(sys.argv) > 2 else NEW

def a_to_b(tok, extra_check=None):
    """Mail into A's support@ is forwarded to desk@example.org on B."""
    mA, mB, before = logmark("A"), logmark("B"), len(sink("B"))
    code, out = post("A", "jeff@customer.example", "support@example.net", mail("jeff@customer.example", "support@example.net", "A to B " + tok, tok))
    f, b = wait_sink("B", before, tok)
    return code, out, f, b, logsince("A", mA), logsince("B", mB)

def b_to_a(tok):
    """Mail into B's help@ is forwarded to team@example.net on A."""
    mA, mB, before = logmark("A"), logmark("B"), len(sink("A"))
    code, out = post("B", "jeff@customer.example", "help@example.org", mail("jeff@customer.example", "help@example.org", "B to A " + tok, tok))
    f, b = wait_sink("A", before, tok)
    return code, out, f, b, logsince("A", mA), logsince("B", mB)

def trust(lg, dom):
    m = re.findall(r'pipe: sealed" domain=' + re.escape(dom) + r' key=\S+ trust=(\S+)', lg)
    return m[-1] if m else None

def fresh(binA=NEW, binB=NEWB, extraA=None, extraB=None, tlsa=("A", "B")):
    reset()
    setup_keys("A", binA); setup_keys("B", binB)
    write_zone(tlsa_for=tlsa)
    start("A", binA, extraA); start("B", binB, extraB)

if __name__ == "__main__":
    print(f"== Scenario 1: A on {NEW}, B on {NEWB}")
    # --- design A through DANE (signed SRV and TLSA, and the policy agrees)
    fresh()
    code, out, f, b, la, lb = a_to_b("S1DANEAB")
    check(code == 200 and f and trust(la, "example.org") == "dane" and not sink("A"),
          f"A to B: sealed with a DANE-checked key, sent over Line, opened and delivered by B ({out}, trust={trust(la,'example.org')})")
    code, out, f, b, la, lb = b_to_a("S1DANEBA")
    check(code == 200 and f and trust(lb, "example.net") == "dane" and not sink("B")[1:] ,
          f"B to A: sealed with a DANE-checked key, over Line, opened and delivered by A (trust={trust(lb,'example.net')})")

    # --- design A through the HTTPS policy only (no TLSA published)
    fresh(tlsa=())
    code, out, f, b, la, lb = a_to_b("S1POLAB")
    check(code == 200 and f and trust(la, "example.org") == "policy", f"A to B: sealed with the key from the HTTPS policy (trust={trust(la,'example.org')})")
    code, out, f, b, la, lb = b_to_a("S1POLBA")
    check(code == 200 and f and trust(lb, "example.net") == "policy", f"B to A: sealed with the key from the HTTPS policy (trust={trust(lb,'example.net')})")

    # --- design A through a pin set by hand
    reset(); setup_keys("A", NEW); setup_keys("B", NEWB); write_zone(tlsa_for=())
    pa, pb = tlsa("A")[1], tlsa("B")[1]
    start("A", NEW, {"ALIASZERO_LINE_PEERS": f"example.org={pb}"}); start("B", NEWB, {"ALIASZERO_LINE_PEERS": f"example.net={pa}"})
    code, out, f, b, la, lb = a_to_b("S1PINAB")
    check(code == 200 and f and trust(la, "example.org") == "pinned", f"A to B: sealed with a hand-set pin (trust={trust(la,'example.org')})")
    code, out, f, b, la, lb = b_to_a("S1PINBA")
    check(code == 200 and f and trust(lb, "example.net") == "pinned", f"B to A: sealed with a hand-set pin (trust={trust(lb,'example.net')})")

    # --- design B over the SMTP path, both ways, then a replay and unsigned copies
    fresh(extraA={"ALIASZERO_LINE": "off", "ALIASZERO_LINE_LISTEN": ""}, extraB={"ALIASZERO_LINE": "off", "ALIASZERO_LINE_LISTEN": ""})
    sealed = {}
    for src, dst, alias, tok in (("A", "B", "support@example.net", "S1SMTPAB"), ("B", "A", "help@example.org", "S1SMTPBA")):
        before = len(sink(src)); m = logmark(src)
        code, out = post(src, "jeff@customer.example", alias, mail("jeff@customer.example", alias, "smtp " + tok, tok))
        time.sleep(1.5)
        got = [open(x, "rb").read() for x in sink(src)[before:]]
        env = got[0].split(b"\r\n", 1)[0].decode() if got else ""
        frm = re.search(r"from=(\S+)", env).group(1) if got else ""
        rcpt = re.search(r"rcpt=(\S+)", env).group(1) if got else ""
        raw = got[0].split(b"\r\n", 1)[1] if got else b""
        check(len(got) == 1 and tok.encode() not in raw and b"Hello, token" not in raw and b"Subject: smtp" not in raw,
              f"{src} to {dst} by SMTP: the mail that leaves {src} is sealed, its subject and body can't be read on the way ({len(raw)} bytes)")
        sealed[src] = (frm, rcpt, raw)
        before = len(sink(dst))
        code, out = post(dst, frm, rcpt, raw)
        f, b = wait_sink(dst, before, tok)
        check(code == 200 and f and b"Subject: smtp " + tok.encode() in b, f"{dst} opens the sealed mail from {src} and delivers it ({out})")
    # replay: the same sealed bytes again
    frm, rcpt, raw = sealed["A"]
    before = len(sink("B"))
    code, out = post("B", frm, rcpt, raw)
    time.sleep(1.5)
    check(code == 200 and "dropped" in out and len(sink("B")) == before, f"replayed copy at B: dropped, not delivered twice ({out})")
    stop("B"); start("B", NEWB, {"ALIASZERO_LINE": "off", "ALIASZERO_LINE_LISTEN": ""})
    code, out = post("B", frm, rcpt, raw)
    time.sleep(1.5)
    check(code == 200 and "dropped" in out and len(sink("B")) == before, f"replayed copy after B restarts: still dropped ({out})")

    # unsigned copies: sealed to B's key with no signature
    pol = f"{L}/B/pipe/policy/example.org.txt"
    def unsigned(frm, extra_head="", ar=None):
        p = f"{L}/u.eml"; o = f"{L}/u.sealed"
        open(p, "wb").write(mail(frm, "desk@example.org", "unsigned", "S1UNS" + frm.split("@")[1]))
        r = sh(f"{BIN}/seallab", "seal", pol, frm, "desk@example.org", p, o)
        assert r.returncode == 0, r.stderr
        raw = open(o, "rb").read()
        if ar:
            raw = ar.encode() + b"\r\n" + raw
        before = len(sink("B"))
        code, out = post("B", frm, "desk@example.org", raw)
        time.sleep(1.2)
        return code, out, len(sink("B")) - before
    code, out, n = unsigned("someone@example.net")
    check(code == 422 and n == 0, f"unsigned sealed mail claiming a signing domain (example.net): refused ({code} {out})")
    code, out, n = unsigned("someone@example.com")
    check(code == 422 and n == 0, f"unsigned sealed mail from a domain with no key and no edge DMARC pass: refused ({code} {out})")
    code, out, n = unsigned("someone@example.com", ar="Authentication-Results: mx.attacker.example; dmarc=pass header.from=example.com")
    check(code == 422 and n == 0, f"same with a DMARC pass from another server name: refused ({code} {out})")
    code, out, n = unsigned("someone@example.com", ar="Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=example.com")
    check(code == 200 and n == 1, f"same with Cloudflare's DMARC pass for example.com: accepted and delivered ({code} {out})")

    # --- wrong-domain From over Line
    fresh()
    pb = tlsa("B")[1]
    def linesend(env_from, head_from, tok):
        p = f"{L}/l.eml"; open(p, "wb").write(mail(head_from, "desk@example.org", "line " + tok, tok))
        before = len(sink("B"))
        r = sh("ip", "netns", "exec", "A", f"{BIN}/seallab", "linesend", f"{L}/A/line.key", "11.0.0.2:7443", pb, "example.org", env_from, "desk@example.org", p)
        time.sleep(1.2)
        return r.stdout.strip() + r.stderr.strip(), len(sink("B")) - before
    out, n = linesend("a@example.net", "boss@example.net", "S1LINEOK")
    check(out == "accepted" and n == 1, f"Line control: A's key, From in example.net: accepted ({out})")
    out, n = linesend("a@example.net", "ceo@victim.example", "S1LINEBAD1")
    check(out.startswith("refused") and "550" in out and n == 0, f"Line: A's key, envelope in example.net but From header ceo@victim.example: refused ({out})")
    out, n = linesend("a@victim.example", "ceo@victim.example", "S1LINEBAD2")
    check(out.startswith("refused") and n == 0, f"Line: A's key, envelope and From in victim.example: refused ({out})")
    two = mail("boss@example.net", "desk@example.org", "two froms", "S1LINEBAD3").replace(b"To:", b"From: ceo@victim.example\r\nTo:", 1)
    open(f"{L}/l2.eml", "wb").write(two)
    before = len(sink("B"))
    r = sh("ip", "netns", "exec", "A", f"{BIN}/seallab", "linesend", f"{L}/A/line.key", "11.0.0.2:7443", pb, "example.org", "a@example.net", "desk@example.org", f"{L}/l2.eml")
    time.sleep(1.2)
    check(r.stdout.startswith("refused") and len(sink("B")) == before, f"Line: two From headers, one of them foreign: refused ({r.stdout.strip()})")

    # --- DNS timeout
    # a) A already knows B; then every DNS answer to A stops
    code, out, f, b, la, lb = a_to_b("S1DNSWARM")
    ctl("A", "drop *\n")
    code, out, f, b, la, lb = a_to_b("S1DNSDOWN")
    check(code == 200 and f and "sending unsealed" not in la and "pipe: sealed" in la,
          f"DNS stops answering A after it met B: mail still goes sealed from the kept policy ({out})")
    ctl("A", "")
    # b) A restarts while DNS is down: it must remember B's policy
    stop("A"); start("A", NEW); ctl("A", "drop *\n")
    before = len(sink("B")); beforeA = len(sink("A")); mA = logmark("A")
    cold = mail("jeff@customer.example", "support@example.net", "dns cold", "S1DNSCOLD")
    code, out = post("A", "jeff@customer.example", "support@example.net", cold)
    time.sleep(20)
    la = logsince("A", mA)
    leaked = [x for x in sink("A")[beforeA:] if b"S1DNSCOLD" in open(x, "rb").read()]
    gotB = [x for x in sink("B")[before:] if b"S1DNSCOLD" in open(x, "rb").read()]
    check(not leaked and "sending unsealed" not in la, f"DNS down when A has just restarted: nothing goes plain ({code} {out}; plain copies {len(leaked)}, at B {len(gotB)})")
    print("    A log:", " | ".join(l[l.find('msg='):][:170] for l in la.splitlines() if "WARN" in l or "sealed" in l or "held" in l.lower())[:1800])
    check(code in (502, 503), f"and A answers with a temporary error, so the sending server keeps the mail and tries again ({code})")
    ctl("A", "")
    # the sending server tries again, as Cloudflare does, until it is taken
    end = time.time() + 420
    while time.time() < end:
        code, out = post("A", "jeff@customer.example", "support@example.net", cold)
        if code == 200:
            break
        time.sleep(30)
    f, b = wait_sink("B", before, "S1DNSCOLD", secs=30)
    la = logsince("A", mA)
    check(f is not None and "sending unsealed" not in la and len([x for x in sink("B")[before:] if b"S1DNSCOLD" in open(x,"rb").read()]) == 1, f"after DNS answers again, the retried mail reaches B sealed, once ({'arrived' if f else 'not arrived'}, last answer {out})")
    print("    A log after:", " | ".join(l[l.find('msg='):][:170] for l in logsince("A", mA).splitlines() if "WARN" in l or "sealed" in l or "retr" in l)[-1200:])

    # c) B has never met A and its DNS is down when sealed mail from A arrives by SMTP
    fresh(extraA={"ALIASZERO_LINE": "off", "ALIASZERO_LINE_LISTEN": ""}, extraB={"ALIASZERO_LINE": "off", "ALIASZERO_LINE_LISTEN": ""})
    before = len(sink("A"))
    post("A", "jeff@customer.example", "support@example.net", mail("jeff@customer.example", "support@example.net", "dns recv", "S1DNSRECV"))
    time.sleep(1.5)
    x = open(sink("A")[before], "rb").read()
    env = x.split(b"\r\n", 1)[0].decode(); raw = x.split(b"\r\n", 1)[1]
    frm = re.search(r"from=(\S+)", env).group(1); rcpt = re.search(r"rcpt=(\S+)", env).group(1)
    ctl("B", "drop *\n")
    before = len(sink("B"))
    code, out = post("B", frm, rcpt, raw)
    time.sleep(1)
    check(code in (502, 503), f"B can't look up A's keys (DNS down): sealed mail gets a temporary error, so the sender tries again ({code} {out})")
    check(len(sink("B")) == before, "and nothing was let through unchecked")
    ctl("B", "")
    code, out = post("B", frm, rcpt, raw)
    f, b = wait_sink("B", before, "S1DNSRECV")
    check(code == 200 and f, f"the retry after DNS answers again is opened and delivered ({out})")
    summary()
