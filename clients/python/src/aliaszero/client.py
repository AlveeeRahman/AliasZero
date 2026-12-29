"""Server-side client for the AliasZero inbound API. Uses only the standard library."""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping

from .contact import Contact, ascii_lower
from .message import build_contact_message
from .signature import Body, _bytes, sign

HANDLED = ("forwarded", "replied", "dropped", "duplicate")


class AliasZeroError(Exception):
    """Base class for every error this package raises."""

    def __init__(self, message: str, http_status: int | None = None):
        super().__init__(message)
        self.http_status = http_status


class AliasZeroRejected(AliasZeroError):
    """The relay refused the message for good (HTTP 413 or 422). Do not retry."""


class AliasZeroAuthError(AliasZeroError):
    """Bad secret, or clocks more than five minutes apart (HTTP 401)."""


class AliasZeroBadRequest(AliasZeroError):
    """The request was malformed (HTTP 400)."""


class AliasZeroTemporaryError(AliasZeroError):
    """Network failure, timeout or a 5xx. Safe to retry later."""


class AliasZeroValidationError(AliasZeroError):
    """The contact input failed validation. Nothing was sent."""

    def __init__(self, errors: dict[str, str]):
        super().__init__("contact input is not valid")
        self.errors = errors


def _header(value: str) -> str:
    """Carry a UTF-8 address in an HTTP header. urllib only sends latin-1, so
    each UTF-8 byte goes in as one character. The server reads the raw bytes
    back as UTF-8, and the signature covers the original text."""
    return value.encode("utf-8").decode("latin-1")


def plain_http_warning(endpoint: str) -> str:
    """Explain the risk of http:// to a host other than this machine.

    It only warns, because a private network between two containers can be fine.
    """
    u = urllib.parse.urlsplit(endpoint)
    host = (u.hostname or "").strip("[]")
    if u.scheme != "http" or host in ("localhost", "::1") or host.startswith("127."):
        return ""
    return (
        f"AliasZero: {u.netloc} is reached over plain http, so the message travels unencrypted. "
        "Use https:// unless this is a private network you control."
    )


class AliasZeroClient:
    """Signs and posts messages to AliasZero. Keep it on the server: it holds the secret."""

    def __init__(
        self,
        endpoint: str,
        secret: str,
        *,
        support_address: str | None = None,
        timeout: float = 30.0,
        health_url: str | None = None,
        clock: Callable[[], float] = time.time,
        opener: Callable[..., Any] | None = None,
    ):
        if not endpoint:
            raise AliasZeroError("endpoint is required")
        if not secret or len(secret) < 32:
            raise AliasZeroError("secret must be at least 32 characters, the same rule the server uses")
        warning = plain_http_warning(endpoint)
        if warning:
            logging.getLogger("aliaszero").warning(warning)
        self.endpoint = endpoint
        self._secret = secret
        self.support_address = support_address
        self.timeout = timeout
        self.health_url = health_url or (endpoint[: -len("/inbound")] + "/healthz" if endpoint.rstrip("/").endswith("/inbound") else None)
        self._clock = clock
        self._open = opener or urllib.request.urlopen

    def __repr__(self) -> str:  # never print the secret
        return f"AliasZeroClient(endpoint={self.endpoint!r}, support_address={self.support_address!r})"

    def send(self, raw: Body, *, to: str, envelope_from: str = "") -> str:
        """Post one raw message, signed. Returns "forwarded", "replied", "dropped", or "duplicate" when the same signed post was already handled."""
        body = _bytes(raw)
        ts = str(int(self._clock()))
        req = urllib.request.Request(
            self.endpoint,
            data=body,
            method="POST",
            headers={
                "Content-Type": "message/rfc822",
                "User-Agent": "aliaszero-python/0.1",
                "X-AliasZero-Timestamp": ts,
                "X-AliasZero-From": _header(envelope_from),
                "X-AliasZero-To": _header(to),
                "X-AliasZero-Signature": sign(self._secret, ts, envelope_from, to, body),
            },
        )
        try:
            with self._open(req, timeout=self.timeout) as res:
                code, text = res.status, res.read()
        except urllib.error.HTTPError as e:
            code, text = e.code, e.read()
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise AliasZeroTemporaryError(f"AliasZero unreachable: {e}") from e

        try:
            data = json.loads(text or b"{}")
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        if 200 <= code < 300 and data.get("status") in HANDLED:
            return data["status"]
        why = data.get("reject") or data.get("error") or f"HTTP {code}"
        if code in (413, 422):
            raise AliasZeroRejected(why, code)
        if code == 401:
            raise AliasZeroAuthError(why, code)
        if code == 400:
            raise AliasZeroBadRequest(why, code)
        raise AliasZeroTemporaryError(why, code)

    def submit_contact(
        self,
        data: Contact | Mapping[str, Any],
        *,
        to: str | None = None,
        default_subject: str = "Contact form",
    ) -> dict[str, str]:
        """Check contact form input, build the message and send it.

        Returns {"status": ..., "message_id": ...}. A filled honeypot returns
        {"status": "ignored"} and sends nothing.
        """
        c = data if isinstance(data, Contact) else Contact.from_mapping(data)
        if c.website:
            return {"status": "ignored"}
        errors = c.errors()
        dest = to or self.support_address
        # The relay takes mail from its own domain for its own, so a visitor
        # who types an address there would never be heard. This message wins
        # over the others for the email field, also for "x@support.domain."
        if dest and _domain_of(c.email) and _domain_of(c.email) == _domain_of(dest):
            errors["email"] = OWN_ADDRESS_ERROR
        if errors:
            raise AliasZeroValidationError(errors)
        if not dest:
            raise AliasZeroError("no support address: pass support_address to the client or to= here")
        built = build_contact_message(c, to=dest, default_subject=default_subject)
        status = self.send(built.raw, to=built.envelope_to, envelope_from=built.envelope_from)
        return {"status": status, "message_id": built.message_id}

    def health(self) -> bool:
        """True when GET /healthz answers "ok". Reachable only on the server's own host."""
        if not self.health_url:
            return False
        try:
            with self._open(urllib.request.Request(self.health_url), timeout=self.timeout) as res:
                return res.status == 200 and res.read().strip() == b"ok"
        except (urllib.error.URLError, OSError):
            return False


OWN_ADDRESS_ERROR = "Please enter your own email address."


def _domain_of(addr: str) -> str:
    """The domain of ``addr`` ("Name <a@b>" too), lower case, without a final dot."""
    addr = addr.strip()
    i = addr.rfind("<")
    if i >= 0 and addr.endswith(">"):
        addr = addr[i + 1 : -1]
    at = addr.rfind("@")
    if at < 0:
        return ""
    d = ascii_lower(addr[at + 1 :])
    return d[:-1] if d.endswith(".") else d
