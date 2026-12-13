#!/usr/bin/env bash
# Starts two real aliaszero instances, A (example.net) in namespace A and
# B (example.org) in namespace B, each advertising Line to the other through
# the made-up DNS that up.sh starts. Run up.sh first. Made-up domains only.
# MODE_A and MODE_B set ALIASZERO_LINE (prefer or require). PEER_PIN_B
# overrides the pin A expects for B (used for the wrong-pin test).
set -euo pipefail
LAB=${LAB:-/tmp/linelab/run}
BIN=${BIN:-/tmp/linelab}
cd "$LAB"
for n in A B; do
  if [ -f az$n.pid ]; then kill "$(cat az$n.pid)" 2>/dev/null || true; rm -f az$n.pid; fi
done
sleep 0.5
for n in A B; do
  mkdir -p $n
  [ -f $n/line.key ] || "$BIN/aliaszero" line keygen "$LAB/$n/line.key" >/dev/null
  [ -f secret ] || openssl rand -hex 32 > secret
done
PIN_A=$("$BIN/aliaszero" line pin "$LAB/A/line.key")
PIN_B=$("$BIN/aliaszero" line pin "$LAB/B/line.key")
PEER_PIN_B=${PEER_PIN_B:-$PIN_B}

common() {
  echo "ALIASZERO_SECRET='$(cat secret)'"
  echo "ALIASZERO_SMTP_HOST='127.0.0.1'"
  echo "ALIASZERO_SMTP_PORT='2525'"
  echo "ALIASZERO_SMTP_PQ='require'"
  echo "ALIASZERO_OWNERS='boss@inbox.example'"
  echo "ALIASZERO_LISTEN='127.0.0.1:8090'"
  echo "SSL_CERT_FILE='$LAB/ca.pem'"
}
{ common
  echo "ALIASZERO_DOMAIN='example.net'"
  echo "ALIASZERO_ALIASES='support@example.net;team@example.net'"
  echo "ALIASZERO_ALIAS_INBOXES='support@example.net=desk@example.org; team@example.net=team-desk@inbox.example'"
  echo "ALIASZERO_DB_PATH='$LAB/A/aliaszero.db'"
  echo "ALIASZERO_LINE='${MODE_A:-prefer}'"
  echo "ALIASZERO_LINE_KEY='$LAB/A/line.key'"
  echo "ALIASZERO_LINE_LISTEN='10.0.0.1:7443'"
  echo "ALIASZERO_LINE_PEERS='example.org=$PEER_PIN_B${PEER_ADDR_B:+@$PEER_ADDR_B}'"
} > A/env
{ common
  echo "ALIASZERO_DOMAIN='example.org'"
  echo "ALIASZERO_ALIASES='desk@example.org;help@example.org'"
  echo "ALIASZERO_ALIAS_INBOXES='desk@example.org=desk-staff@inbox.example; help@example.org=team@example.net'"
  echo "ALIASZERO_DB_PATH='$LAB/B/aliaszero.db'"
  echo "ALIASZERO_LINE='${MODE_B:-prefer}'"
  echo "ALIASZERO_LINE_KEY='$LAB/B/line.key'"
  echo "ALIASZERO_LINE_LISTEN='10.0.0.2:7443'"
  echo "ALIASZERO_LINE_PEERS='example.net=$PIN_A'"
} > B/env
chmod 600 A/env B/env
for n in A B; do
  ip netns exec $n env -i PATH=/usr/bin:/bin BIN="$BIN" ENVF="$LAB/$n/env" nohup bash -c 'set -a; . "$ENVF"; exec "$BIN/aliaszero" serve' > az$n.log 2>&1 &
  echo $! > az$n.pid
done
sleep 1.5
for n in A B; do
  ip netns exec $n python3 -c "import urllib.request;print('$n', urllib.request.urlopen('http://127.0.0.1:8090/healthz',timeout=3).read().decode().strip())" || { echo "instance $n did not start"; tail -20 az$n.log; exit 1; }
done
