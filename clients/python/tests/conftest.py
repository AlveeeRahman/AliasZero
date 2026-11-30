import json
import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
SECRET = "aliaszero-dev-secret-do-not-use-in-production"
DEV_URL = os.environ.get("ALIASZERO_DEV_URL")


def pytest_configure():
    import django
    from django.conf import settings

    if not settings.configured:
        settings.configure(
            DEBUG=False,
            SECRET_KEY="tests-only",
            ALLOWED_HOSTS=["testserver"],
            INSTALLED_APPS=["django.contrib.contenttypes", "aliaszero.django"],
            ROOT_URLCONF="tests.urls",
            MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
            DATABASES={},
            ALIASZERO={
                "ENDPOINT": f"{DEV_URL or 'http://127.0.0.1:1'}/inbound",
                "SECRET": SECRET,
                "SUPPORT_ADDRESS": "support@buildforpeople.dev",
                "TIMEOUT": 5,
            },
        )
        django.setup()


@pytest.fixture
def vector():
    return json.loads((REPO / "internal/server/testdata/signature.json").read_text())


@pytest.fixture
def dev():
    if not DEV_URL:
        pytest.skip("ALIASZERO_DEV_URL not set")
    import urllib.request

    urllib.request.urlopen(urllib.request.Request(f"{DEV_URL}/_dev/reset", method="POST"), timeout=5).close()

    def outbox():
        with urllib.request.urlopen(f"{DEV_URL}/_dev/outbox", timeout=5) as r:
            return json.loads(r.read())

    return outbox
