"""The request signature, shared with the Go server and the Cloudflare Worker."""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Union

Body = Union[bytes, str]


def _bytes(body: Body) -> bytes:
    return body.encode("utf-8") if isinstance(body, str) else bytes(body)


def sign(secret: str, ts: str, envelope_from: str, envelope_to: str, body: Body) -> str:
    """Hex HMAC-SHA256 over "<ts>\\n<from>\\n<to>\\n<sha256 hex of body>"."""
    digest = hashlib.sha256(_bytes(body)).hexdigest()
    msg = f"{ts}\n{envelope_from}\n{envelope_to}\n{digest}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def verify_signature(
    secret: str,
    *,
    timestamp: str,
    envelope_from: str,
    envelope_to: str,
    signature: str,
    body: Body,
    now: float | None = None,
    max_skew: int = 300,
) -> bool:
    """Check a signature the way the server does, including the five minute window.

    Odd input, such as a timestamp in non-ASCII digits or a signature that is
    not ASCII, gives False, never an exception."""
    if not isinstance(timestamp, str) or not isinstance(signature, str):
        return False
    if not (timestamp.isascii() and timestamp.isdigit()) or not envelope_to or not signature.isascii():
        return False
    current = int(time.time() if now is None else now)
    if abs(current - int(timestamp)) > max_skew:
        return False
    want = sign(secret, timestamp, envelope_from, envelope_to, body)
    return hmac.compare_digest(want, signature)
