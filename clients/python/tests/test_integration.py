"""End to end against the real AliasZero server code (cmd/aliaszero-devserver)."""

import email
import time
from email import policy

import pytest

from aliaszero import AliasZeroAuthError, AliasZeroClient, AliasZeroRejected

from .conftest import DEV_URL, SECRET


def client(**kw):
    return AliasZeroClient(f"{DEV_URL}/inbound", kw.pop("secret", SECRET), support_address="support@example.com", **kw)


def test_health(dev):
    assert client().health()


def test_contact_form_is_forwarded_with_a_reply_address(dev):
    r = client().submit_contact({"name": "Jané Doe", "email": "jane@customer.example", "subject": "Résumé ✓", "message": "Hello from Python"})
    assert r["status"] == "forwarded"
    out = dev()
    assert len(out) == 1 and out[0]["rcpt"] == "owner@gmail.example"
    m = email.message_from_string(out[0]["raw"], policy=policy.default)
    assert m["Reply-To"].addresses[0].addr_spec.startswith("reply+")
    assert m["Reply-To"].addresses[0].domain == "example.com"
    # The server folds a long name into two RFC 2047 words. Python 3.14 keeps
    # the folding space as well as the encoded one, so compare words, not spaces.
    assert m["From"].addresses[0].display_name.split() == "Jané Doe (jane@customer.example) via Example Support".split()
    assert str(m["Subject"]) == "Résumé ✓"
    # The forward has its own Message-ID, with the returned id last in References.
    assert str(m["References"]).split()[-1] == r["message_id"]
    assert m["Message-ID"] != r["message_id"]
    assert "Hello from Python" in m.get_content()


def test_unknown_recipient_is_rejected(dev):
    with pytest.raises(AliasZeroRejected):
        client().submit_contact({"name": "a", "email": "a@b.example", "message": "m"}, to="nobody@example.com")


def test_wrong_secret_and_stale_clock_are_refused(dev):
    with pytest.raises(AliasZeroAuthError):
        client(secret="z" * 40).submit_contact({"name": "a", "email": "a@b.example", "message": "m"})
    with pytest.raises(AliasZeroAuthError):
        client(clock=lambda: time.time() - 600).submit_contact({"name": "a", "email": "a@b.example", "message": "m"})


@pytest.mark.parametrize("sender", ["李@例え.jp", "jöse@exämple.com"])
def test_a_non_latin_sender_address_is_accepted(dev, sender):
    # The JS client's tests post the same sender to the same dev server, and
    # the relay now treats a byte-identical mail without a Message-ID as a
    # repeat delivery, so this one says it came from Python.
    raw = f"From: {sender}\r\nSubject: hi from Python\r\n\r\nhello\r\n".encode("utf-8")
    assert client().send(raw, to="support@example.com", envelope_from=sender) == "forwarded"
    assert len(dev()) == 1
