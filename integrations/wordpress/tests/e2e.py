"""End to end check of the WordPress plugin on a real WordPress site.

It needs a running WordPress with the plugin and Contact Form 7 active, the
plugin pointed at cmd/aliaszero-devserver, a page with [aliaszero_contact]
and a Contact Form 7 form made from its default template. See
integrations/wordpress/README.md, "Testing". Standard library only.

    python3 e2e.py --wp http://127.0.0.1:8280 --dev http://127.0.0.1:8199 --page 5 --cf7 7
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

FAILS = []


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n     {detail}"))
    if not ok:
        FAILS.append(name)


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def outbox(dev):
    return json.loads(http("GET", f"{dev}/_dev/outbox")[1])


def reset(dev):
    http("POST", f"{dev}/_dev/reset")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--wp", required=True)
    p.add_argument("--dev", required=True)
    p.add_argument("--page", required=True)
    p.add_argument("--cf7", required=True)
    a = p.parse_args()

    status, page = http("GET", f"{a.wp}/?page_id={a.page}")
    action = re.search(r'<form id="aliaszero-[^"]+" class="aliaszero-contact" method="post" action="([^"]+)"', page)
    nonce = re.search(r'name="_wpnonce" value="([^"]+)"', page)
    check("page shows the form with a nonce", status == 200 and bool(action and nonce), f"HTTP {status}")
    if not (action and nonce):
        return
    url = action.group(1).replace("&#038;", "&")
    post = lambda d: http("POST", url, json.dumps(d).encode(), {"Content-Type": "application/json"})

    reset(a.dev)
    s, b = post({"name": "WP Visitor", "email": "wp@customer.example", "subject": "Hello from WordPress", "message": "Sent from the shortcode form", "website": "", "_wpnonce": nonce.group(1)})
    check("form is forwarded", s == 200 and json.loads(b) == {"ok": True, "status": "forwarded"}, f"HTTP {s} {b}")
    out = outbox(a.dev)
    check("owner got one mail with a reply address", len(out) == 1 and "reply+" in out[0]["raw"] and "Hello from WordPress" in out[0]["raw"], json.dumps(out)[:300])

    s, b = post({"name": "", "email": "x", "message": "", "_wpnonce": nonce.group(1)})
    check("bad input gets field errors", s == 400 and "email" in json.loads(b).get("errors", {}), f"HTTP {s} {b}")

    s, b = post({"name": "a", "email": "a@customer.example", "message": "m", "_wpnonce": "wrong"})
    check("wrong nonce is refused", s == 403, f"HTTP {s} {b}")

    reset(a.dev)
    s, b = post({"name": "Bot", "email": "bot@customer.example", "message": "spam", "website": "http://spam.example", "_wpnonce": nonce.group(1)})
    check("honeypot is ignored and nothing is sent", s == 200 and json.loads(b).get("status") == "ignored" and outbox(a.dev) == [], f"HTTP {s} {b}")

    # Contact Form 7, through its own REST route, like its script posts.
    reset(a.dev)
    boundary = uuid.uuid4().hex
    fields = {
        "_wpcf7": a.cf7, "_wpcf7_version": "6", "_wpcf7_locale": "en_US",
        "_wpcf7_unit_tag": f"wpcf7-f{a.cf7}-p{a.page}-o1", "_wpcf7_container_post": a.page,
        "your-name": "CF7 Visitor", "your-email": "cf7@customer.example",
        "your-subject": "Hello from Contact Form 7", "your-message": "Sent from Contact Form 7",
    }
    body = "".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields.items()) + f"--{boundary}--\r\n"
    s, b = http("POST", f"{a.wp}/?rest_route=/contact-form-7/v1/contact-forms/{a.cf7}/feedback", body.encode(), {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    data = json.loads(b) if b.startswith("{") else {}
    check("Contact Form 7 says sent", s == 200 and data.get("status") == "mail_sent", f"HTTP {s} {b[:300]}")
    out = outbox(a.dev)
    check("Contact Form 7 form reached the owner through AliasZero", len(out) == 1 and "Hello from Contact Form 7" in out[0]["raw"] and "reply+" in out[0]["raw"], json.dumps(out)[:300])


if __name__ == "__main__":
    main()
    print("\nall passed" if not FAILS else f"\n{len(FAILS)} failed")
    sys.exit(1 if FAILS else 0)
