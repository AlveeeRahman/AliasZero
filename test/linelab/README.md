# Line lab

Note: `two.sh` still sets the 1.x `ALIASZERO_SMTP_*` settings for its local sink. 2.0.0 refuses them, so the lab needs a local MX before it runs on 2.0. This lab is manual and not part of CI.

Runs AliasZero Line between two Linux network namespaces on one machine. Results and method are in [docs/V2-LINE.md](../../docs/V2-LINE.md). Needs root, `ip` from iproute2, `openssl`, Python 3 and matplotlib for the chart. All domains are made up.

Build the two programs, then run the scripts from this folder:

```
CGO_ENABLED=0 go build -o /tmp/linelab/aliaszero ./cmd/aliaszero
CGO_ENABLED=0 go build -o /tmp/linelab/linelab ./test/linelab
bash test/linelab/up.sh        # namespaces A and B, the link, DNS, SMTP stand-ins
bash test/linelab/two.sh       # two aliaszero servers, A for example.net and B for example.org
bash test/linelab/triggers.sh  # every fallback case
bash test/linelab/sweep.sh     # loss and delay sweep, 8 messages in flight
bash test/linelab/sweep2.sh    # TCP CUBIC baseline and the steady sweep
python3 test/linelab/chart.py /tmp/linelab/run/results.csv docs/images/line
```

`wire.go` is the link. This kernel has no `netem`, so the link drops packets at random and delays them in user space between two TUN devices. Its settings are read from `wire.json` in the run folder every 100 ms: `loss_pct`, `delay_ms`, `rate_mbit`, `queue_packets` and `block_udp_port`.

`send.py` posts a message to a server's `/inbound` with the same signature the Cloudflare Email Worker uses.
