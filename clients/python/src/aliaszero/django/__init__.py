"""Django integration: settings, a ready JSON endpoint and a ContactForm.

Add "aliaszero.django" to INSTALLED_APPS and configure:

    ALIASZERO = {
        "ENDPOINT": "http://127.0.0.1:8090/inbound",
        "SECRET": os.environ["ALIASZERO_SECRET"],
        "SUPPORT_ADDRESS": "support@buildforpeople.dev",
    }
"""

from __future__ import annotations

import os

from aliaszero import AliasZeroClient

_client: AliasZeroClient | None = None
_key: tuple | None = None


def get_client() -> AliasZeroClient:
    """The client built from settings.ALIASZERO. SECRET falls back to the ALIASZERO_SECRET environment variable."""
    from django.conf import settings
    from django.core.exceptions import ImproperlyConfigured

    global _client, _key
    conf = getattr(settings, "ALIASZERO", {}) or {}
    endpoint = conf.get("ENDPOINT")
    secret = conf.get("SECRET") or os.environ.get("ALIASZERO_SECRET")
    support = conf.get("SUPPORT_ADDRESS")
    timeout = float(conf.get("TIMEOUT", 30))
    if not endpoint or not secret or not support:
        raise ImproperlyConfigured("settings.ALIASZERO needs ENDPOINT, SECRET (or ALIASZERO_SECRET) and SUPPORT_ADDRESS")
    key = (endpoint, secret, support, timeout)
    if _client is None or key != _key:
        _client, _key = AliasZeroClient(endpoint, secret, support_address=support, timeout=timeout), key
    return _client
