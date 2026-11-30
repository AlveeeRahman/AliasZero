import email
import json
import os
import re
import urllib.request
from email import policy

import pytest
from django.test import Client, override_settings
from django.conf import settings

DEV = os.environ.get("ALIASZERO_DEV_URL")
FORM = {"name": "Jane", "email": "jane@customer.example", "message": "Hello from the Django example"}


@pytest.fixture
def outbox():
    if not DEV:
        pytest.skip("ALIASZERO_DEV_URL not set")
    conf = {**settings.ALIASZERO, "ENDPOINT": f"{DEV}/inbound", "SECRET": "aliaszero-dev-secret-do-not-use-in-production"}
    with override_settings(ALIASZERO=conf):
        yield _reader()


def _reader():
    urllib.request.urlopen(urllib.request.Request(f"{DEV}/_dev/reset", method="POST"), timeout=5).close()

    def read():
        with urllib.request.urlopen(f"{DEV}/_dev/outbox", timeout=5) as r:
            return json.loads(r.read())

    return read


def token(c):
    page = c.get("/").content.decode()
    return re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', page).group(1)


def test_page_renders_with_csrf_and_honeypot():
    r = Client().get("/")
    assert r.status_code == 200
    html = r.content.decode()
    assert "csrfmiddlewaretoken" in html and 'name="website"' in html


def test_post_without_csrf_is_refused():
    assert Client(enforce_csrf_checks=True).post("/", FORM).status_code == 403


def test_form_post_reaches_the_relay(outbox):
    c = Client(enforce_csrf_checks=True)
    r = c.post("/", {**FORM, "csrfmiddlewaretoken": token(c)})
    assert r.status_code == 200 and "on its way" in r.content.decode()
    out = outbox()
    assert len(out) == 1
    m = email.message_from_string(out[0]["raw"], policy=policy.default)
    assert "Hello from the Django example" in m.get_content()


def test_json_api_with_csrf_header(outbox):
    c = Client(enforce_csrf_checks=True)
    t = token(c)
    r = c.post("/api/contact", data=json.dumps(FORM), content_type="application/json", headers={"X-CSRFToken": t})
    assert r.status_code == 200 and r.json() == {"ok": True, "status": "forwarded"}
    assert len(outbox()) == 1


def test_invalid_form_shows_errors_and_sends_nothing(outbox):
    c = Client()
    r = c.post("/", {"name": "", "email": "nope", "message": ""})
    assert r.status_code == 200 and "errorlist" in r.content.decode()
    assert outbox() == []
