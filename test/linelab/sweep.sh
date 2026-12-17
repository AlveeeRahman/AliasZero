#!/usr/bin/env bash
# Loss and delay sweep: Line (QUIC, one stream per message) against the same
# frames pipelined on one TLS 1.3 TCP connection, both with X25519MLKEM768.
# Run up.sh first and stop two.sh's instances (the bench server takes B's
# port 7443). Writes results.csv in LAB.
set -uo pipefail
LAB=${LAB:-/tmp/linelab/run}
BIN=${BIN:-/tmp/linelab}
N=${N:-1000}
cd "$LAB"
for n in A B; do [ -f az$n.pid ] && kill "$(cat az$n.pid)" 2>/dev/null; rm -f az$n.pid; done
mkdir -p keys; [ -f keys/server.key ] || "$BIN/linelab" keys "$LAB/keys"
ip netns exec B pkill -f "linelab bench-server" 2>/dev/null; sleep 0.5
ip netns exec B nohup "$BIN/linelab" bench-server --keys "$LAB/keys" > bench-server.log 2>&1 &
sleep 1
rm -f results.csv
set_wire() { printf '{"loss_pct":%s,"delay_ms":%s,"rate_mbit":%s}\n' "$1" "$2" "$3" > wire.json; sleep 0.3; }
bench() { # pattern loss delay rate n size
  set_wire "$2" "$3" "$4"
  for proto in line tcp; do
    ip netns exec A timeout 1800 "$BIN/linelab" bench-client --keys "$LAB/keys" --proto $proto --pattern "$1" \
      --n "$5" --size "$6" --label "$2,$3,$4" --out "$LAB/results.csv" >> bench-client.log 2>&1 \
      || echo "FAILED $proto $*" >> bench-client.log
    echo "$(date -u +%T) done $proto $*" >> progress.log
  done
}
for loss in 0 2 4 6 8 10; do bench loss $loss 10 0 $N 16384; done
for delay in 0 5 10 15 20 25; do bench loss 2 $delay 0 $N 16384; done
bench v2 0 10 20 50 16384
bench v2 2 10 20 50 16384
bench v3 0 10 0 30 16384
set_wire 0 0 0
echo "$(date -u +%T) all done" >> progress.log
