"""Scenario 2: one server on an older release, the other on the branch."""
import os
import sys, re, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lab import *
from s1 import a_to_b, b_to_a, trust, fresh

def smtp_leg(src, dst, alias, tok):
    before = len(sink(src))
    code, out = post(src, "jeff@customer.example", alias, mail("jeff@customer.example", alias, "smtp " + tok, tok))
    time.sleep(1.5)
    got = [open(x, "rb").read() for x in sink(src)[before:]]
    if not got:
        return False, False, f"{src} sent nothing ({out})", None
    env = got[0].split(b"\r\n", 1)[0].decode()
    frm = re.search(r"from=(\S+)", env).group(1); rcpt = re.search(r"rcpt=(\S+)", env).group(1)
    raw = got[0].split(b"\r\n", 1)[1]
    sealed = tok.encode() not in raw
    before = len(sink(dst))
    code, out = post(dst, frm, rcpt, raw)
    f, b = wait_sink(dst, before, tok)
    return sealed, bool(code == 200 and f), out, (frm, rcpt, raw)

def pair(old, new):
    for binA, binB in ((old, new), (new, old)):
        tag = f"A={binA} B={binB}"
        fresh(binA, binB)
        code, out, f, b, la, lb = a_to_b("S2LA" + binA[-3:])
        check(code == 200 and f and trust(la, "example.org"), f"{tag}: A to B over Line, sealed (trust={trust(la,'example.org')}), delivered once")
        code, out, f, b, la, lb = b_to_a("S2LB" + binA[-3:])
        check(code == 200 and f and trust(lb, "example.net"), f"{tag}: B to A over Line, sealed (trust={trust(lb,'example.net')}), delivered once")
        bad = [l for l in (log("A") + log("B")).splitlines() if "refused" in l or "sending unsealed" in l or "level=ERROR" in l]
        check(not bad, f"{tag}: no refusal, no plain send, no error in either log" + ("" if not bad else ": " + bad[0][:200]))
        fresh(binA, binB, tlsa=())
        code, out, f, b, la, lb = a_to_b("S2PA" + binA[-3:])
        check(code == 200 and f and trust(la, "example.org") == "policy", f"{tag}: A to B with the HTTPS policy only, sealed and delivered")
        code, out, f, b, la, lb = b_to_a("S2PB" + binA[-3:])
        check(code == 200 and f and trust(lb, "example.net") == "policy", f"{tag}: B to A with the HTTPS policy only, sealed and delivered")
        off = {"ALIASZERO_LINE": "off", "ALIASZERO_LINE_LISTEN": ""}
        fresh(binA, binB, extraA=off, extraB=off)
        s, ok, out, _ = smtp_leg("A", "B", "support@example.net", "S2SA" + binA[-3:])
        check(s and ok, f"{tag}: A to B by SMTP, sealed on the way, opened and delivered ({out})")
        s, ok, out, _ = smtp_leg("B", "A", "help@example.org", "S2SB" + binA[-3:])
        check(s and ok, f"{tag}: B to A by SMTP, sealed on the way, opened and delivered ({out})")
        bad = [l for l in (log("A") + log("B")).splitlines() if "refused" in l or "sending unsealed" in l or "level=ERROR" in l]
        check(not bad, f"{tag}: SMTP legs left no refusal, plain send or error" + ("" if not bad else ": " + bad[0][:200]))
        # Line on at the sender, but the receiver takes no Line: falls back to sealed SMTP
        fresh(binA, binB, extraB={"ALIASZERO_LINE_LISTEN": ""})
        s, ok, out, _ = smtp_leg("A", "B", "support@example.net", "S2FA" + binA[-3:])
        check(s and ok, f"{tag}: A has Line on, B does not listen: A falls back to SMTP, still sealed, delivered ({out})")

if __name__ == "__main__":
    olds = sys.argv[1:] or ["az-222", "az-old"]
    for old in olds:
        print(f"== Scenario 2: {old} with az-new")
        pair(old, "az-new")
    summary()
