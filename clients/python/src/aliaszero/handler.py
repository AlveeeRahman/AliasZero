"""The framework-neutral part of the ready contact handlers for FastAPI and
Flask. It gives the same JSON answers, status codes and limits as the Django
view in aliaszero.django.views, so a page can post to any of them unchanged.

Standard library only. The framework modules read the request and call these.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any, Callable
from urllib.parse import parse_qsl

from .client import AliasZeroClient, AliasZeroError, AliasZeroRejected, AliasZeroValidationError

log = logging.getLogger("aliaszero")
MAX_BODY = 64 * 1024
UNAVAILABLE = "Your message could not be sent right now. Please try again later."
# The relay's reason can name a mail server or say why an address was
# stopped, so the visitor gets this and the reason goes to your log.
REFUSED = "Your message was refused and was not sent. Please contact us another way."
JSON = "application/json"
URLENCODED = "application/x-www-form-urlencoded"
MULTIPART = "multipart/form-data"

Answer = tuple[int, dict[str, Any]]


def client_from_env() -> AliasZeroClient:
    """A client from ALIASZERO_ENDPOINT, ALIASZERO_SECRET and ALIASZERO_SUPPORT_ADDRESS,
    the names the PHP and Laravel clients use. ALIASZERO_TIMEOUT is optional (seconds)."""
    endpoint = os.environ.get("ALIASZERO_ENDPOINT")
    secret = os.environ.get("ALIASZERO_SECRET")
    support = os.environ.get("ALIASZERO_SUPPORT_ADDRESS")
    if not endpoint or not secret or not support:
        # A settings problem, like Django's ImproperlyConfigured: the handler answers 500.
        raise RuntimeError("set ALIASZERO_ENDPOINT, ALIASZERO_SECRET and ALIASZERO_SUPPORT_ADDRESS, or pass a client")
    return AliasZeroClient(endpoint, secret, support_address=support, timeout=float(os.environ.get("ALIASZERO_TIMEOUT") or 30))


def client_getter(client: AliasZeroClient | None) -> Callable[[], AliasZeroClient]:
    """Returns the given client, or builds one from the environment on first use,
    so an app can start before its settings are in place."""
    made: list[AliasZeroClient] = []

    def get() -> AliasZeroClient:
        if client is not None:
            return client
        if not made:
            made.append(client_from_env())
        return made[0]

    return get


def check_length(header: str | None) -> Answer | None:
    """An error answer for a bad or too large Content-Length, or None."""
    try:
        length = int(header or 0)
    except ValueError:
        return 400, {"ok": False, "error": "bad request"}
    if length > MAX_BODY:
        return 413, too_large()
    return None


def too_large() -> dict[str, Any]:
    return {"ok": False, "error": "request too large"}


def media_type(header: str | None) -> str:
    """The media type of a Content-Type header, without parameters, in lower case."""
    return (header or "").split(";", 1)[0].strip().lower()


def unsupported() -> Answer:
    return 415, {"ok": False, "error": "send JSON or a form"}


def unreadable() -> Answer:
    return 400, {"ok": False, "error": "could not read the form"}


def parse_json(body: bytes) -> dict[str, Any] | None:
    """The JSON object in body, or None when it is not one."""
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def parse_urlencoded(body: bytes) -> dict[str, Any] | None:
    """An urlencoded form as a dict. A repeated name keeps its last value, as Django's QueryDict.dict() does."""
    try:
        return dict(parse_qsl(body.decode("utf-8"), keep_blank_values=True, strict_parsing=False))
    except (UnicodeDecodeError, ValueError):
        return None


def submit(get_client: Callable[[], AliasZeroClient], data: dict[str, Any]) -> Answer:
    """Send the form and map the outcome to the shared JSON answer. Never puts
    the secret, a stack trace or a server detail into the answer."""
    try:
        result = get_client().submit_contact(data)
    except AliasZeroValidationError as e:
        return 400, {"ok": False, "errors": e.errors}
    except AliasZeroRejected as e:
        log.warning("aliaszero contact refused: %r", str(e))
        return 422, {"ok": False, "error": REFUSED}
    except AliasZeroError as e:
        # Settings, auth and network problems are ours, not the visitor's.
        log.warning("aliaszero contact failed: %s", type(e).__name__)
        return 502, {"ok": False, "error": UNAVAILABLE}
    except Exception as e:
        # Anything unexpected still gets a plain answer, never a debug page,
        # whose frame locals would include the signing secret.
        log.error("aliaszero contact error: %s", type(e).__name__)
        return 500, {"ok": False, "error": UNAVAILABLE}
    return 200, {"ok": True, "status": result["status"]}
