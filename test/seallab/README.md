# Sealed two-server lab

Runs two AliasZero servers in Linux network namespaces, A (example.net) and B (example.org), each with its own DNS stand-in that signs answers, an HTTPS front for its policy, an SMTP stand-in and Line. Nothing leaves the machine. Needs root, `ip` from iproute2, `openssl` and Python 3. All names are made up.

```
mkdir -p /tmp/seallab/bin
CGO_ENABLED=0 go build -o /tmp/seallab/bin/az-new ./cmd/aliaszero
CGO_ENABLED=0 go build -o /tmp/seallab/bin/seallab ./test/seallab
CGO_ENABLED=0 go build -o /tmp/seallab/bin/linelab ./test/linelab
bash test/seallab/up.sh
python3 test/seallab/s1.py            # both servers on this build
python3 test/seallab/s2.py az-old     # another build beside this one, both ways
python3 test/seallab/s3.py az-old az-new   # upgrade and rollback with mail waiting
```

Build any other version the same way under another name in `/tmp/seallab/bin` (for example `az-old` from an older tag). `LAB` and `BIN` change the two folders.
