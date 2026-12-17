#!/usr/bin/env bash
# Runs each Line fallback trigger between the two real instances and prints
# where the message landed. A sends to support@example.net, which A forwards
# to desk@example.org on B. Over Line it lands in B's SMTP stand-in as
# desk-staff@inbox.example. A fallback lands in A's stand-in as
# desk@example.org. Run up.sh first.
set -uo pipefail
LAB=${LAB:-/tmp/linelab/run}
BIN=${BIN:-/tmp/linelab}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$LAB"
cp zone zone.good

dns_a() { # restart A's DNS with zone file $1, or stop it with "off"
  ip netns exec A pkill -f "linelab dns" 2>/dev/null
  sleep 0.3
  [ "$1" = off ] && return
  cp "$1" zone.a
  ip netns exec A nohup "$BIN/linelab" dns 127.0.0.1:53 "$LAB/zone.a" >/dev/null 2>&1 &
  sleep 0.3
}
count() { ls "$1" | wc -l; }
run() { # name, expected (line|fallback|held)
  local name=$1 want=$2 a0 b0 t0 t1 res got
  a0=$(count sinkA); b0=$(count sinkB); t0=$(date +%s%N)
  sed "s/^Message-ID: <[^>]*>/Message-ID: <$t0@cust.example>/" mail/plain.eml > mail/run.eml
  res=$(ip netns exec A python3 "$HERE/send.py" secret customer@cust.example support@example.net mail/run.eml)
  t1=$(date +%s%N); sleep 0.5
  got=held
  [ "$(count sinkB)" -gt "$b0" ] && got=line
  if [ "$(count sinkA)" -gt "$a0" ]; then
    got=fallback
    head -1 "sinkA/$(ls sinkA | tail -1)" | grep -q 'rcpt=desk@example.org tls=TLS 1.3/X25519MLKEM768' || got="fallback-but-not-PQ"
  fi
  local why; why=$(grep -o 'reason=[a-z_]*\|publishes no Line record\|Line is required' azA.log | tail -1)
  printf '%-34s want=%-8s got=%-8s ms=%-6s http=%-40s log=%s\n' "$name" "$want" "$got" $(( (t1-t0)/1000000 )) "$res" "${why:-none}"
}
fresh() { : > azA.log.keep; cat azA.log >> azA.all.log 2>/dev/null; echo '{}' > wire.json; dns_a zone.good; "$HERE/two.sh" >/dev/null || exit 1; }

fresh;                                        run "baseline over Line" line
echo '{"block_udp_port":7443}' > wire.json;   sleep 0.3
                                              run "UDP blocked on an open connection" held
fresh; sed 's/^line.example.org A .*/line.example.org A 192.0.2.1/' zone.good > zone.bad; dns_a zone.bad
                                              run "no route: udp_unreachable" fallback
fresh; PEER_PIN_B=$("$BIN/aliaszero" line pin "$LAB/A/line.key") "$HERE/two.sh" >/dev/null
                                              run "wrong pin: handshake_failed" fallback
fresh; dns_a off;                             run "DNS down: dns_error" fallback
fresh; grep -v '^_aliaszero-line._udp.example.org' zone.good > zone.none; dns_a zone.none
                                              run "no SRV record: not advertised" fallback
fresh; MODE_A=require "$HERE/two.sh" >/dev/null; echo '{"block_udp_port":7443}' > wire.json; sleep 0.3
                                              run "require mode, UDP blocked" held
fresh; echo '{"block_udp_port":7443}' > wire.json; sleep 0.3
                                              run "UDP blocked: udp_timeout" fallback
                                              run "next message: udp_cooldown" fallback
echo '{}' > wire.json; sleep 0.3
                                              run "UDP open again, in cooldown" fallback
kill "$(cat azA.pid)"; sleep 1   # aliaszero writes its Line status on shutdown
ip netns exec A env -i PATH=/usr/bin:/bin bash -c "set -a; . $LAB/A/env; $BIN/aliaszero line status"
