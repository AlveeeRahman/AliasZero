"""End to end checks against a real AliasZero server and a real mail catcher.

Unlike scripts/platform_replay.py, nothing here is a fake: the site is a real
install (WordPress, Django, Express and so on), AliasZero is the real
`aliaszero serve` with its own database and key, and every mail it sends goes
over SMTP with STARTTLS to Mailpit (https://mailpit.axllent.org), a local mail
catcher, which this script reads through its HTTP API. No mail leaves the
machine. See docs/LIVE-STACK.md for how to bring the stack up.

The owner's answer is posted to /inbound signed with ALIASZERO_SECRET, the way
the Cloudflare Worker posts it. The server must run with
ALIASZERO_REQUIRE_DKIM=false, because the owner's mailbox here has no DKIM key
in DNS. Standard library only.

    ALIASZERO_SECRET=... python3 -I scripts/live_stack.py \\
        --mailpit http://127.0.0.1:8025 --inbound http://127.0.0.1:8090/inbound \\
        wordpress --wp http://127.0.0.1:8280 --page 5 --cf7 4 --wp-cli bin/wpc

    ALIASZERO_SECRET=... python3 -I scripts/live_stack.py ... \\
        wpforms --wp http://127.0.0.1:8280 --page 9 --form 7 --wp-cli bin/wpc

    ALIASZERO_SECRET=... python3 -I scripts/live_stack.py ... \\
        endpoint --name Django --url http://127.0.0.1:8315/api/contact \\
        --csrf-page http://127.0.0.1:8315/

    ALIASZERO_SECRET=... python3 -I scripts/live_stack.py ... \\
        endpoint --name Laravel --url http://127.0.0.1:8320/contact \\
        --xsrf-page http://127.0.0.1:8320/ --throttle 5
"""

import argparse
import email
import email.utils
import hashlib
import hmac
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from email import policy

OWNER = "owner@gmail.example"
SUPPORT = "support@example.com"
REPLY = re.compile(r"reply\+[a-z2-7]{20}@example\.com")
FAILS = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     {detail}"))
    if not ok:
        FAILS.append(name)
    return ok


def http(method, url, body=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Mailpit:
    def __init__(self, base):
        self.base = base.rstrip("/")

    def clear(self):
        http("DELETE", f"{self.base}/api/v1/messages")

    def messages(self):
        _, b = http("GET", f"{self.base}/api/v1/messages?limit=200")
        return list(reversed(json.loads(b).get("messages") or []))  # oldest first

    def raw(self, mid):
        return http("GET", f"{self.base}/api/v1/message/{mid}/raw")[1]

    def wait(self, count, seconds=15):
        """Wait until at least count mails arrived, then a moment for extras."""
        end = time.time() + seconds
        while time.time() < end:
            msgs = self.messages()
            if len(msgs) >= count:
                time.sleep(1)
                return self.messages()
            time.sleep(0.3)
        return self.messages()


def rcpts(m):
    return [a["Address"].lower() for a in (m.get("To") or []) + (m.get("Cc") or []) + (m.get("Bcc") or [])]


def post_inbound(inbound, secret, raw, to, env_from):
    ts = str(int(time.time()))
    digest = hashlib.sha256(raw).hexdigest()
    sig = hmac.new(secret.encode(), f"{ts}\n{env_from}\n{to}\n{digest}".encode(), hashlib.sha256).hexdigest()
    return http("POST", inbound, raw, {
        "Content-Type": "message/rfc822", "X-AliasZero-Timestamp": ts,
        "X-AliasZero-From": env_from, "X-AliasZero-To": to, "X-AliasZero-Signature": sig})


def check_forward_and_answer(a, label, visitor, subject):
    """The newest mail must be the forward to the owner. Answer it as the owner
    and check that the answer reaches the visitor from the support address."""
    msgs = a.mail.wait(1)
    fwd = [m for m in msgs if rcpts(m) == [OWNER] and subject in m.get("Subject", "")]
    if not check(f"{label}: owner got one forward, and nobody else got mail", len(fwd) == 1 and len(msgs) == 1,
                 json.dumps([(m.get("Subject"), rcpts(m)) for m in msgs])):
        return
    raw = a.mail.raw(fwd[0]["ID"])
    msg = email.message_from_string(raw, policy=policy.default)
    m = REPLY.search(str(msg.get("Reply-To", "")))
    check(f"{label}: forward names the visitor and carries a reply address",
          bool(m) and msg.get("X-AliasZero-From", "").lower() == visitor and REPLY.search(str(msg.get("From", ""))) is not None,
          f"From={msg.get('From')} Reply-To={msg.get('Reply-To')} X-AliasZero-From={msg.get('X-AliasZero-From')}")
    if not m:
        return
    reply_to = m.group(0)
    answer = (f"From: Owner <{OWNER}>\r\nTo: <{reply_to}>\r\nSubject: Re: {subject}\r\n"
              f"Date: {email.utils.formatdate()}\r\nMessage-ID: <answer-{time.time_ns()}@gmail.example>\r\n"
              f"In-Reply-To: {msg.get('Message-ID')}\r\nReferences: {msg.get('Message-ID')}\r\nMIME-Version: 1.0\r\n"
              "Content-Type: text/plain; charset=utf-8\r\n\r\nThanks, we are on it.\r\n").encode()
    s, b = post_inbound(a.inbound, a.secret, answer, reply_to, OWNER)
    check(f"{label}: owner's answer accepted", s == 200 and "replied" in b, f"HTTP {s} {b}")
    msgs = a.mail.wait(2)
    ans = [x for x in msgs if rcpts(x) == [visitor]]
    if not check(f"{label}: answer reached only the visitor", len(ans) == 1 and len(msgs) == 2,
                 json.dumps([(x.get("Subject"), rcpts(x)) for x in msgs])):
        return
    raw = a.mail.raw(ans[0]["ID"])
    amsg = email.message_from_string(raw, policy=policy.default)
    check(f"{label}: answer is From the support address and hides the owner's mailbox",
          SUPPORT in str(amsg.get("From", "")).lower() and OWNER not in raw.lower(),
          f"From={amsg.get('From')}")


def wordpress(a):
    if a.wp_cli:
        # The plugin allows five messages per visitor in ten minutes. Start
        # each run with a clean count so a second run in a row still passes.
        subprocess.run(shlex.split(a.wp_cli) + ["transient", "delete", "--all"], capture_output=True, timeout=60)
    status, page = http("GET", f"{a.wp}/?page_id={a.page}")
    action = re.search(r'<form id="aliaszero-[^"]+" class="aliaszero-contact" method="post" action="([^"]+)"', page)
    nonce = re.search(r'name="_wpnonce" value="([^"]+)"', page)
    if not check("page shows the form with a nonce", status == 200 and bool(action and nonce), f"HTTP {status}"):
        return
    url = action.group(1).replace("&#038;", "&")
    post = lambda d: http("POST", url, json.dumps(d).encode(), {"Content-Type": "application/json"})

    a.mail.clear()
    s, b = post({"name": "WP Visitor", "email": "wp@customer.example", "subject": "Hello from WordPress",
                 "message": "Sent from the shortcode form", "website": "", "_wpnonce": nonce.group(1)})
    check("shortcode form: forwarded", s == 200 and json.loads(b) == {"ok": True, "status": "forwarded"}, f"HTTP {s} {b}")
    check_forward_and_answer(a, "shortcode form", "wp@customer.example", "Hello from WordPress")

    a.mail.clear()
    s, b = post({"name": "", "email": "x", "message": "", "_wpnonce": nonce.group(1)})
    check("bad input gets field errors", s == 400 and "email" in json.loads(b).get("errors", {}), f"HTTP {s} {b}")
    s, b = post({"name": "a", "email": "a@customer.example", "message": "m", "_wpnonce": "wrong"})
    check("wrong nonce is refused", s == 403, f"HTTP {s} {b}")
    s, b = post({"name": "Bot", "email": "bot@customer.example", "message": "spam", "website": "http://spam.example",
                 "_wpnonce": nonce.group(1)})
    check("honeypot is ignored", s == 200 and json.loads(b).get("status") == "ignored", f"HTTP {s} {b}")
    time.sleep(2)
    check("no mail sent for bad input, wrong nonce or honeypot", a.mail.messages() == [],
          json.dumps([x.get("Subject") for x in a.mail.messages()]))

    def cf7(subject, email_addr):
        boundary = uuid.uuid4().hex
        fields = {"_wpcf7": a.cf7, "_wpcf7_version": "6", "_wpcf7_locale": "en_US",
                  "_wpcf7_unit_tag": f"wpcf7-f{a.cf7}-p{a.page}-o1", "_wpcf7_container_post": a.page,
                  "your-name": "CF7 Visitor", "your-email": email_addr,
                  "your-subject": subject, "your-message": "Sent from Contact Form 7"}
        body = "".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                       for k, v in fields.items()) + f"--{boundary}--\r\n"
        s, b = http("POST", f"{a.wp}/?rest_route=/contact-form-7/v1/contact-forms/{a.cf7}/feedback", body.encode(),
                    {"Content-Type": f"multipart/form-data; boundary={boundary}"})
        return s, (json.loads(b) if b.startswith("{") else {"raw": b[:300]})

    a.mail.clear()
    s, d = cf7("Hello from Contact Form 7", "cf7@customer.example")
    check("Contact Form 7: says sent", s == 200 and d.get("status") == "mail_sent", f"HTTP {s} {d}")
    check_forward_and_answer(a, "Contact Form 7", "cf7@customer.example", "Hello from Contact Form 7")

    if not a.wp_cli:
        print("skip Contact Form 7 fallback and WordPress's own mail: no --wp-cli")
        return
    wp = shlex.split(a.wp_cli)

    def wpcli(*args):
        return subprocess.run(wp + list(args), capture_output=True, text=True, timeout=60)

    # AliasZero unreachable: Contact Form 7 must send its own mail instead.
    opts = json.loads(wpcli("option", "get", "aliaszero_contact", "--format=json").stdout)
    down = dict(opts, endpoint="http://127.0.0.1:9/inbound")
    wpcli("option", "update", "aliaszero_contact", json.dumps(down), "--format=json")
    try:
        a.mail.clear()
        s, d = cf7("Fallback while AliasZero is down", "down@customer.example")
        check("Contact Form 7 with AliasZero down: still says sent", s == 200 and d.get("status") == "mail_sent",
              f"HTTP {s} {d}")
        msgs = a.mail.wait(1)
        check("Contact Form 7 with AliasZero down: its own mail went out instead",
              len(msgs) == 1 and "Fallback while AliasZero is down" in msgs[0].get("Subject", "")
              and OWNER not in rcpts(msgs[0]), json.dumps([(x.get("Subject"), rcpts(x)) for x in msgs]))
    finally:
        wpcli("option", "update", "aliaszero_contact", json.dumps(opts), "--format=json")

    # The mail route without the plugin: WordPress's own unsigned mail From its
    # own domain to the support address must be dropped, since anyone could
    # forge it.
    a.mail.clear()
    php = ("wp_mail('support@example.com', 'Unsigned site mail', 'Sent by wp_mail', "
           "['From: WordPress <wordpress@example.com>', 'Reply-To: Route Visitor <route@customer.example>']);")
    r = wpcli("eval", php)
    msgs = a.mail.wait(1)
    sent = [x for x in msgs if rcpts(x) == [SUPPORT]]
    if check("WordPress's own mail to the support address left WordPress", len(sent) == 1, r.stderr[-300:]):
        raw = a.mail.raw(sent[0]["ID"]).encode()
        a.mail.clear()
        s, b = post_inbound(a.inbound, a.secret, raw, SUPPORT, "wordpress@example.com")
        time.sleep(2)
        check("unsigned WordPress mail From its own domain is dropped, nothing sent",
              s == 200 and "dropped" in b and a.mail.messages() == [], f"HTTP {s} {b}")

def wpforms(a):
    """WPForms Lite with the plugin's WPForms switch. The form needs a
    notification to the site's admin address and one to the visitor's Email
    field. WPForms can queue its mail in Action Scheduler, so the site runs
    with DISABLE_WP_CRON and this runs the queue through wp-cli after each
    submission."""
    wp = shlex.split(a.wp_cli)

    def wpcli(*args):
        return subprocess.run(wp + list(args), capture_output=True, text=True, timeout=120)

    def run_queue():
        return wpcli("action-scheduler", "run", "--group=wpforms")

    def submit(subject, visitor):
        _, page = http("GET", f"{a.wp}/?page_id={a.page}")
        fields = {"wpforms[id]": a.form, "wpforms[post_id]": a.page, "wpforms[submit]": "wpforms-submit",
                  "wpforms[fields][1]": "WPForms Visitor", "wpforms[fields][2]": visitor,
                  "wpforms[fields][3]": subject, "wpforms[fields][4]": "Sent through WPForms",
                  "wpforms[fields][5]": "A-1001"}
        tok = re.search(r'data-token="([0-9a-f]+)"', page)
        if tok:
            fields["wpforms[token]"] = tok.group(1)
        body = urllib.parse.urlencode(fields).encode()
        return http("POST", f"{a.wp}/?page_id={a.page}", body,
                    {"Content-Type": "application/x-www-form-urlencoded"})

    opts = json.loads(wpcli("option", "get", "aliaszero_contact", "--format=json").stdout)
    run_queue()
    try:
        # Replace mode: AliasZero takes the message, WPForms skips its own
        # notification to the owner and still confirms to the visitor.
        wpcli("option", "update", "aliaszero_contact", json.dumps(dict(opts, wpforms="replace")), "--format=json")
        a.mail.clear()
        visitor = "wpforms@customer.example"
        s, page = submit("Hello from WPForms", visitor)
        check("WPForms: shows its confirmation", s == 200 and "wpforms-confirmation-container" in page, f"HTTP {s}")
        run_queue()
        msgs = a.mail.wait(2)
        conf = [m for m in msgs if rcpts(m) == [visitor]]
        check("WPForms: the forward to the owner and the visitor's confirmation, and no other mail",
              len(msgs) == 2 and len(conf) == 1 and any(rcpts(m) == [OWNER] for m in msgs),
              json.dumps([(m.get("Subject"), rcpts(m)) for m in msgs]))
        if conf:
            http("DELETE", f"{a.mail.base}/api/v1/messages", json.dumps({"IDs": [conf[0]["ID"]]}).encode(),
                 {"Content-Type": "application/json"})
        check_forward_and_answer(a, "WPForms", visitor, "Hello from WPForms")

        # Switch off: WPForms sends both notifications itself, AliasZero gets nothing.
        wpcli("option", "update", "aliaszero_contact", json.dumps(dict(opts, wpforms="off")), "--format=json")
        a.mail.clear()
        submit("WPForms with the switch off", "off@customer.example")
        run_queue()
        msgs = a.mail.wait(2)
        got = sorted(r for m in msgs for r in rcpts(m))
        check("WPForms switch off: its own two notifications went out, nothing through AliasZero",
              len(msgs) == 2 and OWNER not in got and "off@customer.example" in got,
              json.dumps([(m.get("Subject"), rcpts(m)) for m in msgs]))

        # AliasZero unreachable: WPForms must send its own mail instead.
        wpcli("option", "update", "aliaszero_contact",
              json.dumps(dict(opts, wpforms="replace", endpoint="http://127.0.0.1:9/inbound")), "--format=json")
        a.mail.clear()
        submit("WPForms while AliasZero is down", "down@customer.example")
        run_queue()
        msgs = a.mail.wait(2)
        got = sorted(r for m in msgs for r in rcpts(m))
        check("WPForms with AliasZero down: its own two notifications went out instead",
              len(msgs) == 2 and OWNER not in got and "down@customer.example" in got,
              json.dumps([(m.get("Subject"), rcpts(m)) for m in msgs]))
    finally:
        wpcli("option", "update", "aliaszero_contact", json.dumps(opts), "--format=json")


def endpoint(a):
    """A framework's ready contact handler: JSON in, the clients' shared JSON out."""
    label = a.name
    visitor = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") + "@customer.example"
    subject = f"Hello from {label}"
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    statuses = []  # every post to the handler, for the rate limit check
    refused = 0  # posts refused for a missing CSRF token

    def post(data, headers):
        s, b = http("POST", a.url, json.dumps(data).encode(), headers)
        statuses.append(s)
        return s, b

    a.mail.clear()
    if a.csrf_page:
        # Django keeps CSRF on: a page it served hands out the csrftoken
        # cookie, and the page's script sends it back in X-CSRFToken.
        s, _ = post({"name": "No Token", "email": visitor, "message": "x"}, hdrs)
        refused += 1
        check(f"{label}: post without the CSRF token refused", s == 403, f"HTTP {s}")
        with urllib.request.urlopen(a.csrf_page, timeout=30) as r:
            cookies = r.headers.get_all("Set-Cookie") or []
        m = next((re.match(r"csrftoken=([^;]+)", c) for c in cookies if c.startswith("csrftoken=")), None)
        check(f"{label}: page hands out the CSRF cookie", m is not None, f"{cookies}")
        if m:
            hdrs.update({"Cookie": f"csrftoken={m.group(1)}", "X-CSRFToken": m.group(1)})
    if a.xsrf_page:
        # Laravel keeps CSRF on: a page in the web group sets the encrypted
        # XSRF-TOKEN cookie and the session cookie. A script sends every cookie
        # back and the URL-decoded XSRF-TOKEN value in X-XSRF-TOKEN, as Axios does.
        s, _ = post({"name": "No Token", "email": visitor, "message": "x"}, hdrs)
        refused += 1
        check(f"{label}: post without the XSRF token refused with 419", s == 419, f"HTTP {s}")
        with urllib.request.urlopen(a.xsrf_page, timeout=30) as r:
            cookies = r.headers.get_all("Set-Cookie") or []
        jar = dict(c.split(";", 1)[0].split("=", 1) for c in cookies if "=" in c.split(";", 1)[0])
        token = jar.get("XSRF-TOKEN")
        check(f"{label}: page hands out the XSRF-TOKEN and session cookies", token is not None and len(jar) >= 2,
              f"{sorted(jar)}")
        if token:
            s, _ = post({"name": "Bad Token", "email": visitor, "message": "x"},
                        {**hdrs, "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items()), "X-XSRF-TOKEN": "x" + token[1:]})
            refused += 1
            check(f"{label}: post with a wrong XSRF token refused with 419", s == 419, f"HTTP {s}")
            hdrs.update({"Cookie": "; ".join(f"{k}={v}" for k, v in jar.items()),
                         "X-XSRF-TOKEN": urllib.parse.unquote(token)})
    s, b = post({"name": f"{label} Visitor", "email": visitor, "subject": subject,
                 "message": f"Sent through the {label} handler"}, hdrs)
    ok = s == 200 and b.startswith("{") and json.loads(b).get("status") == "forwarded"
    check(f"{label}: handler says forwarded", ok, f"HTTP {s} {b[:300]}")
    if ok:
        check_forward_and_answer(a, label, visitor, subject)
    a.mail.clear()
    bad = {"name": "", "email": "not-an-address", "message": ""}
    s, b = post(bad, hdrs)
    errs = json.loads(b).get("errors", {}) if b.startswith("{") else {}
    check(f"{label}: bad input gets field errors", s == 400 and "email" in errs, f"HTTP {s} {b[:300]}")
    time.sleep(1.5)
    check(f"{label}: nothing sent for bad input", a.mail.messages() == [])
    if a.throttle:
        # Keep posting until the limit answers. A framework may refuse a post
        # without a CSRF token before its rate limit counts it, so both counts pass.
        while 429 not in statuses and len(statuses) <= a.throttle + refused:
            post(bad, hdrs)
        before = statuses.index(429) if 429 in statuses else -1
        counted = "every post" if before == a.throttle else "posts with a valid token"
        check(f"{label}: rate limit answers 429 after {a.throttle} posts ({counted} counted)",
              before in (a.throttle, a.throttle + refused), f"statuses {statuses}")
        s, _ = post({"name": f"{label} Visitor", "email": visitor, "message": "over the limit"}, hdrs)
        check(f"{label}: a good post over the limit is refused too", s == 429, f"HTTP {s}")
        time.sleep(1.5)
        check(f"{label}: nothing sent while limited", a.mail.messages() == [])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mailpit", required=True)
    p.add_argument("--inbound", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("wordpress")
    w.add_argument("--wp", required=True)
    w.add_argument("--page", required=True)
    w.add_argument("--cf7", required=True)
    w.add_argument("--wp-cli", help="command that runs wp-cli for this site, for the fallback and mail route checks")
    f = sub.add_parser("wpforms")
    f.add_argument("--wp", required=True)
    f.add_argument("--page", required=True, help="page with the WPForms form")
    f.add_argument("--form", required=True, help="WPForms form id: Name, Email, Subject, Message, Order number as fields 1 to 5")
    f.add_argument("--wp-cli", required=True, help="command that runs wp-cli for this site")
    e = sub.add_parser("endpoint")
    e.add_argument("--name", required=True)
    e.add_argument("--url", required=True)
    e.add_argument("--csrf-page", help="page that sets the csrftoken cookie, for handlers that keep CSRF on (Django)")
    e.add_argument("--xsrf-page", help="page that sets the XSRF-TOKEN and session cookies, for handlers that keep CSRF on (Laravel)")
    e.add_argument("--throttle", type=int, metavar="N",
                   help="the route allows N posts per window: check that post N+1 gets 429 (start with a fresh window)")
    a = p.parse_args()
    a.secret = os.environ.get("ALIASZERO_SECRET", "")
    if not a.secret:
        sys.exit("set ALIASZERO_SECRET to the server's secret")
    a.mail = Mailpit(a.mailpit)
    {"wordpress": wordpress, "wpforms": wpforms, "endpoint": endpoint}[a.cmd](a)
    print("\nall passed" if not FAILS else f"\n{len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
