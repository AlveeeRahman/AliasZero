#!/usr/bin/env bash
# Second pass, after sweep.sh: the TCP baseline with CUBIC (this lab's kernel
# defaults to BBR), and the steady pattern, where messages arrive every
# 100 ms whatever happens to earlier ones. Appends to results.csv.
set -uo pipefail
LAB=${LAB:-/tmp/linelab/run}
BIN=${BIN:-/tmp/linelab}
N=${N:-1000}
cd "$LAB"
set_wire() { printf '{"loss_pct":%s,"delay_ms":%s,"rate_mbit":%s}\n' "$1" "$2" "$3" > wire.json; sleep 0.3; }
one() { # proto cc pattern loss delay rate n
  set_wire "$4" "$5" "$6"
  ip netns exec A timeout 1800 "$BIN/linelab" bench-client --keys "$LAB/keys" --proto "$1" --tcp-cc "$2" --pattern "$3" \
    --interval 100ms --n "$7" --size 16384 --label "$4,$5,$6" --out "$LAB/results.csv" >> bench-client.log 2>&1 \
    || echo "FAILED $*" >> bench-client.log
  echo "$(date -u +%T) done $*" >> progress.log
}
for loss in 0 2 4 6 8 10; do one tcp cubic loss $loss 10 0 $N; done
for delay in 0 5 10 15 20 25; do one tcp cubic loss 2 $delay 0 $N; done
one tcp cubic v2 0 10 20 50; one tcp cubic v2 2 10 20 50; one tcp cubic v3 0 10 0 30
for loss in 0 2 4 6 8 10; do
  for p in "line x" "tcp cubic" "tcp bbr"; do set -- $p; one $1 $2 steady $loss 10 0 $N; done
done
for delay in 0 5 15 20 25; do
  for p in "line x" "tcp cubic"; do set -- $p; one $1 $2 steady 2 $delay 0 $N; done
done
set_wire 0 0 0
echo "$(date -u +%T) pass 2 done" >> progress.log
