#!/usr/bin/env python3
"""Replay website and shop notification mail through a running devserver.

Each file in testdata/platforms is posted to /inbound as the Cloudflare
Worker would post it, signed with the shared secret. For a platform fixture
the forward must reach the owner only, name the visitor from Reply-To as the
customer and carry a reply address. Then the owner answers through that
reply address, and the answer must go to the visitor From the support
address. A spoof fixture must be dropped with nothing sent.

Usage: platform_replay.py [endpoint] (default http://127.0.0.1:8099)
"""
import email
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.request
from email import policy

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8099"
SECRET = os.environ.get("ALIASZERO_SECRET", "aliaszero-dev-secret-do-not-use-in-production")
OWNER = "owner@gmail.example"
SUPPORT = "support@example.com"
VISITOR = "jane@customer.example"
HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata", "platforms")
REPLY = re.compile(r"reply\+[a-z2-7]{20}@example\.com")


def post(raw: bytes, to: str, env_from: str = "bounces@sender.example") -> str:
    ts = str(int(time.time()))
    digest = hashlib.sha256(raw).hexdigest()
    sig = hmac.new(SECRET.encode(), f"{ts}\n{env_from}\n{to}\n{digest}".encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(BASE + "/inbound", data=raw, method="POST", headers={
        "Content-Type": "message/rfc822", "X-AliasZero-Timestamp": ts,
        "X-AliasZero-From": env_from, "X-AliasZero-To": to, "X-AliasZero-Signature": sig})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.read().decode()
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code} {e.read().decode()}"


def outbox():
    with urllib.request.urlopen(BASE + "/_dev/outbox", timeout=10) as res:
        return json.load(res) or []


def reset():
    urllib.request.urlopen(urllib.request.Request(BASE + "/_dev/reset", method="POST"), timeout=10).close()


def check_platform(raw: bytes) -> str:
    status = post(raw, SUPPORT)
    if "forwarded" not in status:
        return f"not forwarded: {status.strip()}"
    box = outbox()
    if len(box) != 1 or box[0]["rcpt"] != OWNER:
        return f"forward went to {[m['rcpt'] for m in box]}, want only the owner"
    fwd = email.message_from_string(box[0]["raw"], policy=policy.default)
    if fwd.get("X-AliasZero-From") != VISITOR:
        return f"customer is {fwd.get('X-AliasZero-From')!r}, want the visitor"
    m = REPLY.search(str(fwd.get("Reply-To", "")))
    if not m or not REPLY.search(str(fwd.get("From", ""))):
        return "forward From and Reply-To are not the reply address"
    reply_to = m.group(0)
    answer = (f"From: Owner <{OWNER}>\r\nTo: <{reply_to}>\r\nSubject: Re: your message\r\n"
              f"Date: {email.utils.formatdate()}\r\nMessage-ID: <answer-{time.time_ns()}@gmail.example>\r\n"
              f"In-Reply-To: {fwd.get('Message-ID')}\r\nMIME-Version: 1.0\r\n"
              "Content-Type: text/plain; charset=utf-8\r\n\r\nThanks, we are on it.\r\n").encode()
    status = post(answer, reply_to, env_from=OWNER)
    if "replied" not in status:
        return f"owner answer not sent: {status.strip()}"
    box = outbox()
    if len(box) != 2 or box[1]["rcpt"] != VISITOR:
        return f"answer went to {[m['rcpt'] for m in box[1:]]}, want the visitor"
    ans = email.message_from_string(box[1]["raw"], policy=policy.default)
    if SUPPORT not in str(ans.get("From", "")) or OWNER in box[1]["raw"]:
        return "answer is not From the support address, or names the owner's mailbox"
    return ""


def check_spoof(raw: bytes) -> str:
    status = post(raw, SUPPORT)
    if "dropped" not in status:
        return f"want dropped, got {status.strip()}"
    if outbox():
        return f"sent {len(outbox())} mails, want none"
    return ""


def main() -> int:
    passed = failed = 0
    for name in sorted(os.listdir(HERE)):
        if not name.endswith(".eml"):
            continue
        reset()
        with open(os.path.join(HERE, name), "rb") as fh:
            raw = fh.read()
        err = (check_spoof if name.startswith("spoof-") else check_platform)(raw)
        print(("PASS " if not err else "FAIL ") + name + ("" if not err else ": " + err))
        passed, failed = passed + (not err), failed + bool(err)
    print(f"{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
