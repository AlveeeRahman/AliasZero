"""Contact form input and its checks. The rules match the JavaScript package."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

LIMITS = {"name": 100, "email": 254, "subject": 200, "message": 20000, "fields": 20, "field_value": 500}

# What no address character may be: ASCII controls and space, DEL, the C1
# controls, the Unicode spaces and the specials. The domain has no empty
# label (RFC 5321 section 4.1.2). The same rule as every other client.
_NOT_ADDR = "\x00-\x20\x7f-\x9f\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff@<>()\\[\\]\",;:\\\\"
_EMAIL = re.compile(f"^[^{_NOT_ADDR}]+@[^.{_NOT_ADDR}]+(?:\\.[^.{_NOT_ADDR}]+)+\\Z")
_AS_LOCAL = re.compile(f"^[^={_NOT_ADDR}]+\\Z")


def ascii_lower(s: str) -> str:
    """Lower A to Z and nothing else, as the relay compares addresses. Python's
    str.lower would turn U+0130 into "i" with a combining dot and so name
    another mailbox."""
    return s.translate(_ASCII_LOWER)


_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Unicode line breaks the email package refuses in a header, and lone
# surrogates, which cannot be encoded as UTF-8 at all.
_ODD = re.compile("[\u0085\u2028\u2029\ud800-\udfff]")


def clean_line(v: Any) -> str:
    """Trim a single-line value and remove line breaks and control characters."""
    s = "" if v is None else str(v)
    s = re.sub(r"[\r\n]+", " ", s)
    s = _ODD.sub(" ", s)
    return _CONTROL.sub("", s).strip()


def _clean_text(v: Any) -> str:
    s = "" if v is None else str(v)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub("[\ud800-\udfff]", "", s)
    return _CONTROL.sub("", s).strip()


@dataclass
class Contact:
    name: str
    email: str
    message: str
    subject: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    website: str = ""  # honeypot: people leave it empty

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "Contact":
        extra = raw.get("fields") or {}
        fields = {clean_line(k): clean_line(v) for k, v in extra.items()} if isinstance(extra, Mapping) else {}
        return cls(
            name=clean_line(raw.get("name")),
            email=clean_line(raw.get("email")),
            subject=clean_line(raw.get("subject")),
            message=_clean_text(raw.get("message")),
            fields=fields,
            website=clean_line(raw.get("website")),
        )

    def errors(self) -> dict[str, str]:
        """An error per field, or an empty dict when the input is fine."""
        e: dict[str, str] = {}
        if not self.name:
            e["name"] = "Please enter your name."
        elif len(self.name) > LIMITS["name"]:
            e["name"] = f"Keep your name under {LIMITS['name']} characters."
        if not self.email:
            e["email"] = "Please enter your email address."
        elif len(self.email) > LIMITS["email"] or not _EMAIL.match(self.email):
            e["email"] = "Please enter a valid email address."
        if self.subject and len(self.subject) > LIMITS["subject"]:
            e["subject"] = f"Keep the subject under {LIMITS['subject']} characters."
        if not self.message:
            e["message"] = "Please write a message."
        elif len(self.message) > LIMITS["message"]:
            e["message"] = f"Keep the message under {LIMITS['message']} characters."
        if self.fields and (
            len(self.fields) > LIMITS["fields"]
            or any(not k or len(k) > 100 or len(v) > LIMITS["field_value"] for k, v in self.fields.items())
        ):
            e["fields"] = "Too many or too long extra fields."
        return e


def start_address(prefix: str, support_domain: str, customer: str, as_local: str = "") -> str:
    """The address the owner writes to, from the personal mailbox, to send a
    message to ``customer`` from the support address: prefix + "new." + local
    + "=" + domain + "@" + support_domain, for example
    reply+new.jane=example.org@example.com. Empty when ``customer`` is not a
    plain address. ``as_local`` picks the support address to write as, by its
    local part ("founder" gives reply+new.jane=example.org=founder@example.com),
    for a mailbox that answers for more than one. Matches StartAddress and
    StartAddressAs in the Go client."""
    addr = ascii_lower(clean_line(customer))
    i = addr.rfind("<")
    if i >= 0 and addr.endswith(">"):
        addr = addr[i + 1 : -1]
    if len(addr) > LIMITS["email"] or not _EMAIL.match(addr) or "@" in prefix + support_domain or " " in prefix + support_domain or not support_domain:
        return ""
    local, _, dom = addr.partition("@")
    as_local = ascii_lower(as_local.strip(" \t"))
    if as_local and not _AS_LOCAL.match(as_local):
        return ""
    chosen = f"={as_local}" if as_local else ""
    return _fit_smtp(f"{ascii_lower(prefix)}new.{local}={dom}{chosen}@{ascii_lower(support_domain)}")


def _fit_smtp(addr: str) -> str:
    """``addr`` when it keeps the limits of RFC 5321 section 4.5.3.1, counted
    in octets: 64 for the local part and 254 for the address. Otherwise "".
    Matches fitSMTP in the Go client."""
    raw = addr.encode("utf-8")
    at = raw.rfind(b"@")
    if at < 1 or at > 64 or len(raw) > 254:
        return ""
    return addr


def subject_start(customer: str, subject: str) -> str:
    """The Subject for a Subject start: the owner writes a new mail to the
    support address itself, for example founder@example.com, with this
    Subject, and the server sends it to ``customer`` from that address with
    the Subject ``subject``. For example "jane@example.org: Your listing is
    live". Empty when ``customer`` is not a plain address. Matches
    SubjectStart in the Go client."""
    addr = ascii_lower(clean_line(customer))
    i = addr.rfind("<")
    if i >= 0 and addr.endswith(">"):
        addr = addr[i + 1 : -1]
    if len(addr) > LIMITS["email"] or not _EMAIL.match(addr) or not _fit_smtp(addr):
        return ""
    return f"{addr}: {clean_line(subject)}"
