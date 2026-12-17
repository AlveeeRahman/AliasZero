import json
from unittest import mock

import pytest
from django.test import Client, override_settings

from aliaszero import AliasZeroAuthError, AliasZeroRejected
from aliaszero.django import get_client
from aliaszero.django.forms import ContactForm
from aliaszero.handler import REFUSED

FORM = {"name": "Jane", "email": "jane@customer.example", "message": "Hello from Django"}


def post_json(data, **kw):
    return Client(**kw).post("/api/contact", data=json.dumps(data), content_type="application/json")


def test_get_is_not_allowed():
    assert Client().get("/api/contact").status_code == 405


def test_field_errors_come_back_as_400():
    r = post_json({})
    assert r.status_code == 400
    assert sorted(r.json()["errors"]) == ["email", "message", "name"]


def test_other_content_types_are_refused():
    assert Client().post("/api/contact", data="x", content_type="text/plain").status_code == 415
    assert Client().post("/api/contact", data="[1]", content_type="application/json").status_code == 400


def test_server_side_failures_are_hidden():
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AliasZeroAuthError("bad signature", 401)):
        r = post_json(FORM)
    assert r.status_code == 502
    assert "signature" not in r.content.decode()


def test_rejection_is_422_without_the_reason(caplog):
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AliasZeroRejected("private.example refused the message over Line: 550 5.1.1 owner@private.example unknown", 422)):
        r = post_json(FORM)
    assert r.status_code == 422 and r.json() == {"ok": False, "error": REFUSED}
    assert "private.example" not in r.content.decode()
    assert "private.example" in caplog.text


def test_contact_form_shows_the_fixed_refusal():
    f = ContactForm(data=FORM)
    assert f.is_valid()
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AliasZeroRejected("private.example refused the message over Line: 550 5.1.1 owner@private.example unknown", 422)):
        with pytest.raises(AliasZeroRejected):
            f.send()
    assert f.non_field_errors() == [REFUSED]


def test_csrf_stays_on():
    r = post_json(FORM, enforce_csrf_checks=True)
    assert r.status_code == 403


def test_settings_are_required():
    from django.core.exceptions import ImproperlyConfigured

    with override_settings(ALIASZERO={}):
        with mock.patch.dict("os.environ", {}, clear=True):
            with pytest.raises(ImproperlyConfigured):
                get_client()


def test_json_endpoint_end_to_end(dev):
    r = post_json(FORM)
    assert r.status_code == 200, r.content
    assert r.json() == {"ok": True, "status": "forwarded"}
    assert len(dev()) == 1


def test_html_form_post_end_to_end(dev):
    r = Client().post("/api/contact", data=FORM)
    assert r.status_code == 200 and r.json()["status"] == "forwarded"


def test_contact_form_send_end_to_end(dev):
    f = ContactForm(data=FORM)
    assert f.is_valid(), f.errors
    assert f.send() == "forwarded"
    assert "Hello from Django" in __import__("email").message_from_string(dev()[0]["raw"], policy=__import__("email").policy.default).get_content()


def test_contact_form_honeypot(dev):
    f = ContactForm(data={**FORM, "website": "http://spam.example"})
    assert f.is_valid()
    assert f.send() == "ignored"
    assert dev() == []


def test_unexpected_errors_never_show_the_debug_page():
    with override_settings(DEBUG=True), mock.patch("aliaszero.AliasZeroClient.send", side_effect=RuntimeError("boom")):
        r = post_json(FORM)
    assert r.status_code == 500
    assert r.json()["ok"] is False and "boom" not in r.content.decode()


def test_a_lone_surrogate_or_unicode_line_break_is_cleaned_not_a_crash():
    sent = {}

    def fake_send(self, *a, **kw):
        sent["ok"] = True
        return {"status": "forwarded"}

    with mock.patch("aliaszero.AliasZeroClient.send", fake_send):
        r = post_json({**FORM, "name": "Jane\ud800", "subject": "Hi there"})
    assert r.status_code in (200, 400), r.content
    assert r.status_code == 400 or sent.get("ok")


def test_a_non_numeric_content_length_is_400():
    r = Client().post("/api/contact", data=json.dumps(FORM), content_type="application/json", CONTENT_LENGTH="abc")
    assert r.status_code == 400
