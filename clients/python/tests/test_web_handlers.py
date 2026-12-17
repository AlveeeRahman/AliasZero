"""The FastAPI and Flask contact handlers. Each case runs on both, and the
answers must match the Django view's (tests/test_django.py)."""

import email
import json
from email import policy
from unittest import mock

import pytest

from aliaszero import AliasZeroAuthError, AliasZeroClient, AliasZeroRejected
from aliaszero.handler import REFUSED

from .conftest import DEV_URL, SECRET

FORM = {"name": "Jane", "email": "jane@customer.example", "message": "Hello from a handler"}
SORRY = "Your message could not be sent right now. Please try again later."


def make_client():
    return AliasZeroClient(f"{DEV_URL or 'http://127.0.0.1:1'}/inbound", SECRET, support_address="support@example.com", timeout=5)


class FastAPIApp:
    def __init__(self, client=None):
        pytest.importorskip("fastapi")
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from aliaszero.fastapi import contact_router

        app = FastAPI()
        app.include_router(contact_router(client), prefix="/api")
        self.http = TestClient(app, raise_server_exceptions=False)

    def get(self):
        return self.http.get("/api/contact").status_code

    def post(self, body=None, content_type=None, headers=None, data=None, files=None):
        h = dict(headers or {})
        if content_type:
            h["Content-Type"] = content_type
        r = self.http.post("/api/contact", content=body, data=data, files=files, headers=h)
        return r.status_code, r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text


class FlaskApp:
    def __init__(self, client=None):
        pytest.importorskip("flask")
        from flask import Flask

        from aliaszero.flask import contact_blueprint

        app = Flask(__name__)
        app.register_blueprint(contact_blueprint(client), url_prefix="/api")
        self.http = app.test_client()

    def get(self):
        return self.http.get("/api/contact").status_code

    def post(self, body=None, content_type=None, headers=None, data=None, files=None):
        h = dict(headers or {})
        kw = {}
        if files:
            kw["data"] = {**(data or {}), **{k: (__import__("io").BytesIO(v[1]), v[0]) for k, v in files.items()}}
            kw["content_type"] = "multipart/form-data"
        elif data is not None:
            kw["data"] = data
        else:
            kw["data"] = body
            if content_type:
                kw["content_type"] = content_type
        r = self.http.post("/api/contact", headers=h, **kw)
        return r.status_code, r.get_json(silent=True) if r.is_json else r.get_data(as_text=True)


@pytest.fixture(params=[FastAPIApp, FlaskApp], ids=["fastapi", "flask"])
def kind(request):
    return request.param


@pytest.fixture
def app(kind):
    return kind(make_client())


def post_json(app, data, **kw):
    return app.post(json.dumps(data).encode(), "application/json", **kw)


def test_get_is_not_allowed(app):
    assert app.get() == 405


def test_field_errors_come_back_as_400(app):
    s, b = post_json(app, {})
    assert s == 400
    assert b["ok"] is False and sorted(b["errors"]) == ["email", "message", "name"]


def test_other_content_types_are_refused(app):
    assert app.post(b"x", "text/plain") == (415, {"ok": False, "error": "send JSON or a form"})
    assert app.post(b"[1]", "application/json") == (400, {"ok": False, "error": "could not read the form"})
    assert app.post(b"{not json", "application/json")[0] == 400


def test_a_large_body_is_413(app):
    s, b = post_json(app, {**FORM, "message": "x" * (64 * 1024)})
    assert s == 413 and b == {"ok": False, "error": "request too large"}


def test_a_chunked_large_body_is_413_too(kind):
    # No Content-Length: the size is counted while reading.
    a = kind(make_client())
    big = json.dumps({**FORM, "message": "x" * (64 * 1024)}).encode()
    if kind is FastAPIApp:
        r = a.http.post("/api/contact", content=iter([big[:1000], big[1000:]]), headers={"Content-Type": "application/json"})
        status = r.status_code
    else:
        import io

        r = a.http.post("/api/contact", input_stream=io.BytesIO(big), content_type="application/json", headers={"Transfer-Encoding": "chunked"})
        status = r.status_code
    assert status == 413


def test_a_non_numeric_content_length_is_400(app):
    # Both test clients write their own Content-Length, so this one goes in by hand.
    body = json.dumps(FORM).encode()
    if isinstance(app, FastAPIApp):
        import asyncio

        sent = []

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(msg):
            sent.append(msg)

        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
                 "path": "/api/contact", "raw_path": b"/api/contact", "root_path": "", "query_string": b"",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"), (b"content-length", b"abc")],
                 "client": ("127.0.0.1", 1), "server": ("testserver", 80)}
        asyncio.run(app.http.app(scope, receive, send))
        assert sent[0]["status"] == 400
        assert json.loads(sent[1]["body"]) == {"ok": False, "error": "bad request"}
    else:
        from werkzeug.test import EnvironBuilder, run_wsgi_app

        env = EnvironBuilder(path="/api/contact", method="POST", data=body, content_type="application/json").get_environ()
        env["CONTENT_LENGTH"] = "abc"
        out, status, _ = run_wsgi_app(app.http.application, env)
        assert status.startswith("400") and json.loads(b"".join(out)) == {"ok": False, "error": "bad request"}


def test_server_side_failures_are_hidden(app):
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AliasZeroAuthError("bad signature", 401)):
        s, b = post_json(app, FORM)
    assert s == 502 and b == {"ok": False, "error": SORRY}
    assert SECRET not in json.dumps(b)


def test_rejection_is_422_without_the_reason(app, caplog):
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AliasZeroRejected("private.example refused the message over Line: 550 5.1.1 owner@private.example unknown", 422)):
        assert post_json(app, FORM) == (422, {"ok": False, "error": REFUSED})
    assert "private.example" in caplog.text


def test_unexpected_errors_get_a_plain_500(app):
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=RuntimeError("boom " + SECRET)):
        s, b = post_json(app, FORM)
    assert s == 500 and b == {"ok": False, "error": SORRY}


def test_missing_settings_are_a_plain_500_without_the_secret(kind, monkeypatch):
    for k in ("ALIASZERO_ENDPOINT", "ALIASZERO_SECRET", "ALIASZERO_SUPPORT_ADDRESS"):
        monkeypatch.delenv(k, raising=False)
    s, b = post_json(kind(None), FORM)
    assert s == 500 and b == {"ok": False, "error": SORRY}


def test_settings_from_the_environment(kind, monkeypatch):
    monkeypatch.setenv("ALIASZERO_ENDPOINT", "http://127.0.0.1:1/inbound")
    monkeypatch.setenv("ALIASZERO_SECRET", SECRET)
    monkeypatch.setenv("ALIASZERO_SUPPORT_ADDRESS", "support@example.com")
    seen = {}

    def fake_send(self, raw, *, to, envelope_from=""):
        seen["to"] = to
        return "forwarded"

    with mock.patch("aliaszero.AliasZeroClient.send", fake_send):
        assert post_json(kind(None), FORM) == (200, {"ok": True, "status": "forwarded"})
    assert seen["to"] == "support@example.com"


def test_honeypot_sends_nothing(app):
    with mock.patch("aliaszero.AliasZeroClient.send", side_effect=AssertionError("must not send")):
        assert post_json(app, {**FORM, "website": "http://spam.example"}) == (200, {"ok": True, "status": "ignored"})


def test_a_lone_surrogate_is_cleaned_not_a_crash(app):
    with mock.patch("aliaszero.AliasZeroClient.send", return_value="forwarded"):
        s, _ = app.post(b'{"name": "Jane\\ud800", "email": "jane@customer.example", "message": "hi"}', "application/json")
    assert s in (200, 400)


def test_json_end_to_end(app, dev):
    assert post_json(app, FORM) == (200, {"ok": True, "status": "forwarded"})
    out = dev()
    assert len(out) == 1 and out[0]["rcpt"] == "owner@gmail.example"
    m = email.message_from_string(out[0]["raw"], policy=policy.default)
    assert "Hello from a handler" in m.get_content()


def test_urlencoded_form_end_to_end(app, dev):
    s, b = app.post(data=FORM)
    assert (s, b) == (200, {"ok": True, "status": "forwarded"})
    assert len(dev()) == 1


def test_multipart_form_end_to_end(app, dev):
    s, b = app.post(data=FORM, files={"note": ("note.txt", b"ignored")})
    assert (s, b) == (200, {"ok": True, "status": "forwarded"})
    assert len(dev()) == 1


def test_repeated_form_names_keep_the_last_value(app):
    seen = {}

    def fake_send(self, raw, *, to, envelope_from=""):
        seen["raw"] = raw
        return "forwarded"

    with mock.patch("aliaszero.AliasZeroClient.send", fake_send):
        s, _ = app.post(b"name=First&name=Last&email=jane%40customer.example&message=hi", "application/x-www-form-urlencoded")
    assert s == 200
    assert b"Last" in seen["raw"] and b"First" not in seen["raw"]


def test_base_package_needs_neither_framework():
    import subprocess
    import sys

    code = "import sys, aliaszero, aliaszero.fastapi, aliaszero.flask, aliaszero.handler; print(any(m in sys.modules for m in ('fastapi', 'flask', 'starlette', 'werkzeug')))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "False"
