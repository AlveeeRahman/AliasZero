"""Check an ARC set with dkimpy, an outside implementation of RFC 8617.

Usage: verify.py MESSAGE_FILE SELECTOR DOMAIN RECORD_FILE

The key record is served from RECORD_FILE instead of DNS. Prints the chain
result and exits 0 only when dkimpy says "pass".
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

    cv, results, comment = dkim.arc_verify(msg, dnsfunc=dnsfunc)
    print("dkimpy", dkim.__version__ if hasattr(dkim, "__version__") else "", "cv=" + cv.decode(), comment)
    for r in results:
        print(r)
    return 0 if cv == b"pass" else 1


if __name__ == "__main__":
    sys.exit(main())
