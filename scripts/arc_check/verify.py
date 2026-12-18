"""Check a signed message with dkimpy, an outside implementation of RFC 6376
(DKIM) and RFC 8617 (ARC).

Usage: verify.py MESSAGE_FILE SELECTOR DOMAIN RECORD_FILE

The key record is served from RECORD_FILE instead of DNS. Prints the DKIM
result and the ARC chain result, and exits 0 only when dkimpy passes both.
"""
import sys

import dkim


def main():
    msg_path, selector, domain, record_path = sys.argv[1:5]
    with open(msg_path, "rb") as f:
        msg = f.read()
    with open(record_path, "rb") as f:
        record = f.read().strip()
    name = ("%s._domainkey.%s." % (selector, domain)).encode()

    def dnsfunc(qname, timeout=5):
        q = qname if isinstance(qname, bytes) else qname.encode()
        return record if q.rstrip(b".") == name.rstrip(b".") else None

    dkim_ok = dkim.verify(msg, dnsfunc=dnsfunc)
    print("dkimpy dkim.verify", "pass" if dkim_ok else "fail")
    cv, results, comment = dkim.arc_verify(msg, dnsfunc=dnsfunc)
    print("dkimpy", dkim.__version__ if hasattr(dkim, "__version__") else "", "cv=" + cv.decode(), comment)
    for r in results:
        print(r)
    return 0 if dkim_ok and cv == b"pass" else 1


if __name__ == "__main__":
    sys.exit(main())
