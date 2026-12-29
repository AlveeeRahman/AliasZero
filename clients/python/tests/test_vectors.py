"""The cases every AliasZero client answers the same
(internal/server/testdata/client-vectors.json)."""

import json
from pathlib import Path

from aliaszero import start_address, verify_signature
from aliaszero.client import _domain_of
from aliaszero.contact import Contact

REPO = Path(__file__).resolve().parents[3]
V = json.loads((REPO / "internal/server/testdata/client-vectors.json").read_text())
SIG = json.loads((REPO / "internal/server/testdata/signature.json").read_text())


def test_start_addresses():
    for c in V["start"]:
        assert (c["customer"], c["as"], start_address(V["prefix"], V["support_domain"], c["customer"], c["as"])) == (c["customer"], c["as"], c["want"])
    for c in V["case"]:
        assert start_address(c["prefix"], c["support_domain"], c["customer"]) == c["want"]


def test_email_addresses():
    for c in V["email"]:
        e = Contact.from_mapping({"name": "n", "email": c["email"], "message": "m"}).errors()
        assert (c["email"], "email" not in e) == (c["email"], c["valid"])


def test_own_domain():
    for c in V["own"]:
        d = _domain_of(c["email"])
        assert (c["email"], bool(d) and d == _domain_of(V["support"])) == (c["email"], c["own"])


def test_signatures():
    for c in V["verify"]:
        got = verify_signature(SIG["secret"], timestamp=c["ts"], envelope_from=SIG["from"], envelope_to=SIG["to"], signature=c["signature"], body=SIG["body"], now=V["now"])
        assert (c["name"], got) == (c["name"], c["want"])
