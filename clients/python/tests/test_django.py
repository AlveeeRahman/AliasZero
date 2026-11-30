import json
from unittest import mock

import pytest
from django.test import Client, override_settings

from aliaszero import AliasZeroAuthError, AliasZeroRejected
from aliaszero.django import get_client
from aliaszero.django.forms import ContactForm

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


def test_rejection_is_422():
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AliasZeroRejected("unknown recipient", 422)):
        r = post_json(FORM)
    assert r.status_code == 422 and r.json() == {"ok": False, "error": "unknown recipient"}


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
