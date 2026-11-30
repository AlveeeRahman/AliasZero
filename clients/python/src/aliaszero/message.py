"""Builds the plain-text message AliasZero forwards as customer mail."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime

from .contact import Contact, clean_line


@dataclass
class BuiltMessage:
    raw: bytes
    message_id: str
    envelope_from: str
    envelope_to: str


def build_contact_message(
    c: Contact,
    *,
    to: str,
    message_id_domain: str | None = None,
    default_subject: str = "Contact form",
    date: datetime | None = None,
) -> BuiltMessage:
    """Turn checked contact input into a raw RFC 5322 message."""
    to = clean_line(to)
    domain = message_id_domain or (to.split("@", 1)[1] if "@" in to else "localhost")
    message_id = f"<{secrets.token_hex(16)}@{domain}>"
    text = c.message
    if c.fields:
        text += "\n\n--\n" + "\n".join(f"{clean_line(k)}: {clean_line(v)}" for k, v in c.fields.items())

    msg = EmailMessage(policy=policy.SMTP)
    local, _, host = c.email.rpartition("@")
    msg["From"] = Address(display_name=clean_line(c.name), username=local, domain=host)
    msg["To"] = to
    msg["Subject"] = clean_line(c.subject) or default_subject
    msg["Date"] = format_datetime(date or datetime.now(timezone.utc))
    msg["Message-ID"] = message_id
    msg.set_content(text + "\n", charset="utf-8", cte="base64")
    return BuiltMessage(raw=msg.as_bytes(), message_id=message_id, envelope_from=c.email, envelope_to=to)
