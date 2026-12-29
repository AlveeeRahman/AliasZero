import email
import io
import json
import urllib.error
from datetime import datetime, timezone
from email import policy

import pytest

from aliaszero import (
    AliasZeroAuthError,
    AliasZeroBadRequest,
    AliasZeroClient,
    AliasZeroError,
    AliasZeroRejected,
    AliasZeroTemporaryError,
    AliasZeroValidationError,
    Contact,
    build_contact_message,
    sign,
    verify_signature,
)

from .conftest import SECRET


def test_signature_matches_the_shared_vector(vector):
    assert sign(vector["secret"], vector["ts"], vector["from"], vector["to"], vector["body"]) == vector["signature"]
    assert sign(vector["secret"], vector["ts"], vector["from"], vector["to"], vector["body"].encode()) == vector["signature"]


def test_verify_checks_clock_and_content(vector):
    kw = dict(timestamp=vector["ts"], envelope_from=vector["from"], envelope_to=vector["to"], signature=vector["signature"])
    assert verify_signature(vector["secret"], body=vector["body"], now=1_800_000_000, **kw)
    assert verify_signature(vector["secret"], body=vector["body"], now=1_800_000_299, **kw)
    assert not verify_signature(vector["secret"], body=vector["body"], now=1_800_000_301, **kw)
    assert not verify_signature(vector["secret"], body=vector["body"] + "x", now=1_800_000_000, **kw)
    assert not verify_signature(vector["secret"], body=vector["body"], now=1_800_000_000, **{**kw, "timestamp": "1.8e9"})


def test_contact_validation_names_every_bad_field():
    assert Contact.from_mapping({"name": " Jane ", "email": "jane@customer.example", "message": "hi"}).errors() == {}
    errs = Contact.from_mapping({"name": "", "email": "nope", "message": ""}).errors()
    assert sorted(errs) == ["email", "message", "name"]
    assert Contact.from_mapping({"name": "a", "email": "a b@c.d", "message": "m"}).errors()["email"]


def test_message_round_trips_through_the_email_parser():
    c = Contact.from_mapping(
        {"name": 'Jané O"Neil', "email": "jane@customer.example", "subject": "Résumé ✓", "message": "Line one\nLine two ü", "fields": {"page": "/pricing"}}
    )
    m = build_contact_message(c, to="support@example.com", date=datetime(2026, 11, 30, 8, tzinfo=timezone.utc))
    parsed = email.message_from_bytes(m.raw, policy=policy.default)
    assert parsed["From"].addresses[0].display_name == 'Jané O"Neil'
    assert parsed["From"].addresses[0].addr_spec == "jane@customer.example"
    assert str(parsed["Subject"]) == "Résumé ✓"
    assert parsed["Content-Transfer-Encoding"] == "base64"
    # base64 text keeps the canonical CRLF line breaks of RFC 2045
    assert parsed.get_content().replace("\r\n", "\n") == "Line one\nLine two ü\n\n--\npage: /pricing\n"
    assert m.message_id.endswith("@example.com>")
    assert all(len(line) <= 78 for line in m.raw.split(b"\r\n"))


def test_line_breaks_cannot_inject_headers():
    c = Contact.from_mapping({"name": "Eve\r\nBcc: victim@x.example", "email": "eve@x.example", "subject": "hi\nBcc: v@x.example", "message": "m"})
    raw = build_contact_message(c, to="support@example.com").raw
    head = raw.split(b"\r\n\r\n", 1)[0]
    assert not any(line.lower().startswith(b"bcc:") for line in head.split(b"\r\n"))


class FakeResponse(io.BytesIO):
    def __init__(self, status, body):
        super().__init__(body)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def opener_for(status, payload, seen=None):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def _open(req, timeout=None):
        if seen is not None:
            seen.append(req)
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, "err", {}, io.BytesIO(body))
        return FakeResponse(status, body)

    return _open


def test_client_signs_what_it_sends():
    seen = []
    c = AliasZeroClient("http://x/inbound", SECRET, opener=opener_for(200, {"status": "forwarded"}, seen))
    assert c.send(b"From: a@b.example\r\n\r\nx\r\n", to="support@example.com", envelope_from="a@b.example") == "forwarded"
    req = seen[0]
    h = {k.lower(): v for k, v in req.header_items()}
    assert verify_signature(
        SECRET,
        timestamp=h["x-aliaszero-timestamp"],
        envelope_from=h["x-aliaszero-from"],
        envelope_to=h["x-aliaszero-to"],
        signature=h["x-aliaszero-signature"],
        body=req.data,
    )
    assert "secret" not in repr(c).lower() or SECRET not in repr(c)


@pytest.mark.parametrize(
    "status,payload,cls",
    [
        (422, {"reject": "unknown recipient"}, AliasZeroRejected),
        (413, {"reject": "message too large"}, AliasZeroRejected),
        (401, {"error": "bad signature"}, AliasZeroAuthError),
        (400, {"error": "missing headers"}, AliasZeroBadRequest),
        (502, {"error": "temporary failure"}, AliasZeroTemporaryError),
        (503, b"<html>busy</html>", AliasZeroTemporaryError),
        (200, {"status": "new-thing"}, AliasZeroTemporaryError),
    ],
)
def test_client_maps_status_codes(status, payload, cls):
    c = AliasZeroClient("http://x/inbound", SECRET, opener=opener_for(status, payload))
    with pytest.raises(cls) as e:
        c.send("x", to="support@example.com")
    assert e.value.http_status == status


def test_a_repeated_post_counts_as_handled():
    # The server answers "duplicate" when the same signed post comes again.
    c = AliasZeroClient("http://x/inbound", SECRET, opener=opener_for(200, {"status": "duplicate"}))
    assert c.send("x", to="support@example.com") == "duplicate"


def test_network_failure_is_temporary():
    def down(req, timeout=None):
        raise urllib.error.URLError("refused")

    with pytest.raises(AliasZeroTemporaryError):
        AliasZeroClient("http://x/inbound", SECRET, opener=down).send("x", to="s@x.example")


def test_client_refuses_bad_settings():
    with pytest.raises(AliasZeroError):
        AliasZeroClient("http://x/inbound", "short")
    with pytest.raises(AliasZeroError):
        AliasZeroClient("", SECRET)


def test_submit_contact_validates_and_honours_the_honeypot():
    seen = []
    c = AliasZeroClient("http://x/inbound", SECRET, support_address="support@example.com", opener=opener_for(200, {"status": "forwarded"}, seen))
    with pytest.raises(AliasZeroValidationError) as e:
        c.submit_contact({"name": "", "email": "x", "message": ""})
    assert sorted(e.value.errors) == ["email", "message", "name"]
    assert c.submit_contact({"name": "Bot", "email": "b@x.example", "message": "spam", "website": "http://spam"}) == {"status": "ignored"}
    assert seen == []
    assert c.health_url == "http://x/healthz"


def test_plain_http_to_another_host_warns_but_still_works(caplog):
    from aliaszero.client import plain_http_warning

    assert plain_http_warning("http://127.0.0.1:8090/inbound") == ""
    assert plain_http_warning("http://localhost/inbound") == ""
    assert plain_http_warning("https://relay.example/inbound") == ""
    with caplog.at_level("WARNING", logger="aliaszero"):
        c = AliasZeroClient("http://relay.example/inbound", SECRET, opener=opener_for(200, {"status": "forwarded"}, []))
    assert "plain http" in caplog.text
    assert c.send("x", to="s@x.example") == "forwarded"


def test_start_address_matches_the_go_client():
    from aliaszero import start_address

    assert start_address("reply+", "example.com", "Jane <Jane.Doe@Example.org>") == "reply+new.jane.doe=example.org@example.com"
    assert start_address("reply+", "example.com", "d.sample@acme-nord.de.example") == "reply+new.d.sample=acme-nord.de.example@example.com"
    assert start_address("reply+", "example.com", "not an address") == ""
    assert start_address("reply+", "example.com", "") == ""


def test_start_address_can_name_the_support_address():
    from aliaszero import start_address

    assert start_address("reply+", "example.com", "Jane <Jane.Doe@Example.org>", as_local="Founder") == "reply+new.jane.doe=example.org=founder@example.com"
    assert start_address("reply+", "example.com", "jane@example.org", as_local="") == "reply+new.jane=example.org@example.com"
    assert start_address("reply+", "example.com", "jane@example.org", as_local="a@b") == ""
    assert start_address("reply+", "example.com", "jane@example.org", as_local="x=y") == ""


def test_subject_start_matches_the_go_client():
    from aliaszero import subject_start

    assert subject_start("Jane <Jane.Doe@Example.org>", "Your listing is live") == "jane.doe@example.org: Your listing is live"
    assert subject_start("d.sample@acme-nord.de.example", " Hi\r\n") == "d.sample@acme-nord.de.example: Hi"
    assert subject_start("not an address", "Hi") == ""
    # Longer than mail allows: refused at once, however it is built.
    assert subject_start("!@!." + "!." * 100_000 + "@", "Hi") == ""
    assert subject_start("j@" + "a." * 150 + "example", "Hi") == ""
    assert subject_start("", "Hi") == ""


# Shared with the Go, TypeScript and PHP tests: RFC 5321 section 4.5.3.1
# limits a local part to 64 octets and an address to 254, in octets.
def test_start_address_keeps_rfc5321_octet_limits():
    from aliaszero import start_address, subject_start

    x = lambda n: "x" * n  # noqa: E731
    assert start_address("reply+", "example.com", "jane@" + x(41) + ".example") == "reply+new.jane=" + x(41) + ".example@example.com"
    assert start_address("reply+", "example.com", "jane@" + x(42) + ".example") == ""
    assert start_address("reply+", "example.com", "ö" * 20 + "@" + x(15) + ".example") == ""
    assert start_address("reply+", "example.com", "jane@" + x(36) + ".example") == "reply+new.jane=" + x(36) + ".example@example.com"
    assert start_address("reply+", "example.com", "jane@" + x(36) + ".example", as_local="founder") == ""
    assert start_address("reply+", "example.com", "a" * 60 + "@" + "b" * 61 + ".example") == ""
    assert subject_start("e" * 64 + "@x.example", "Hi") == "e" * 64 + "@x.example: Hi"
    assert subject_start("e" * 65 + "@x.example", "Hi") == ""
    assert subject_start("ö" * 130 + "@x.example", "Hi") == ""
    assert subject_start("jane@" + "ö" * 130 + ".example", "Hi") == ""


def test_verify_signature_returns_false_on_odd_input(vector):
    kw = dict(envelope_from=vector["from"], envelope_to=vector["to"], body=vector["body"], now=1_800_000_000)
    for ts in ["²", "1800000000\n", "+1800000000", "１８００"]:
        assert verify_signature(vector["secret"], timestamp=ts, signature="0" * 64, **kw) is False
    assert verify_signature(vector["secret"], timestamp=vector["ts"], signature="é" * 64, **kw) is False


def test_a_contact_from_the_support_domain_is_refused():
    from aliaszero import AliasZeroValidationError

    c = AliasZeroClient("http://127.0.0.1:1/inbound", SECRET, support_address="support@example.com")
    for email in ["support@example.com", "anyone@EXAMPLE.COM", "x@example.com."]:
        with pytest.raises(AliasZeroValidationError) as e:
            c.submit_contact({"name": "Eve", "email": email, "message": "m"})
        assert e.value.errors["email"] == "Please enter your own email address."
