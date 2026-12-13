# Line build notes

Short working notes for whoever picks this branch up.

## Done
- Line transport, tests for each fallback trigger, settings, serve wiring, CLI, doctor.
- Lab: user-space loss link between two network namespaces (this kernel has no netem), made-up DNS with SRV, SMTP stand-in, QUIC and TCP benchmark.
- Two real instances (up.sh, two.sh, send.py): A (example.net) and B (example.org) deliver to each other over Line with X25519MLKEM768. Plain, S/MIME and PGP bodies arrive byte for byte. The SMTP leg out of each instance used TLS 1.3 with X25519MLKEM768.

## Next
- Fallback triggers end to end, loss and delay sweep, chart, docs, merge into zero_v2.
