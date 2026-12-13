"""Posts one signed message to an aliaszero /inbound, the way the Worker does.
Usage (inside the instance's namespace): send.py SECRET_FILE FROM TO EML_FILE"""
import hashlib, hmac, sys, time, urllib.request

secret = open(sys.argv[1]).read().strip().encode()
frm, to, body = sys.argv[2], sys.argv[3], open(sys.argv[4], "rb").read()
ts = str(int(time.time()))
msg = f"{ts}\n{frm}\n{to}\n{hashlib.sha256(body).hexdigest()}".encode()
req = urllib.request.Request("http://127.0.0.1:8090/inbound", data=body, method="POST", headers={
    "X-AliasZero-Timestamp": ts, "X-AliasZero-From": frm, "X-AliasZero-To": to,
    "X-AliasZero-Signature": hmac.new(secret, msg, hashlib.sha256).hexdigest()})
try:
    r = urllib.request.urlopen(req, timeout=150)
    print(r.status, r.read().decode().strip())
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode().strip())
