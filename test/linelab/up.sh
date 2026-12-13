#!/usr/bin/env bash
# Starts the Line lab: namespaces A and B joined by the user-space link,
# made-up DNS and an SMTP stand-in in each. Run as root. All domains are
# made up. LAB is the work directory, BIN holds linelab and aliaszero.
set -euo pipefail
LAB=${LAB:-/tmp/linelab/run}
BIN=${BIN:-/tmp/linelab}
mkdir -p "$LAB"
cd "$LAB"

for ns in A B; do ip netns del $ns 2>/dev/null || true; done
pkill -f "$BIN/linelab" 2>/dev/null || true
sleep 0.3
ip netns add A
ip netns add B
echo '{}' > wire.json
nohup "$BIN/linelab" wire /run/netns/A /run/netns/B "$LAB/wire.json" > wire.log 2>&1 &
for i in $(seq 50); do ip netns exec B ip link show tB >/dev/null 2>&1 && break; sleep 0.1; done
ip netns exec A ip link set lo up
ip netns exec B ip link set lo up
ip netns exec A ip addr add 10.0.0.1/24 dev tA
ip netns exec B ip addr add 10.0.0.2/24 dev tB
ip netns exec A ip link set tA up
ip netns exec B ip link set tB up

cat > zone <<Z
example.net NONE x
example.org NONE x
_aliaszero-line._udp.example.net SRV 0 0 7443 line.example.net
line.example.net A 10.0.0.1
_aliaszero-line._udp.example.org SRV 0 0 7443 line.example.org
line.example.org A 10.0.0.2
inbox.example NONE x
Z
for ns in A B; do
  mkdir -p /etc/netns/$ns sink$ns
  echo "nameserver 127.0.0.1" > /etc/netns/$ns/resolv.conf
  ip netns exec $ns nohup "$BIN/linelab" dns 127.0.0.1:53 "$LAB/zone" > dns$ns.log 2>&1 &
done

if [ ! -f ca.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -keyout ca.key -out ca.pem -subj /CN=lab-ca >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout sink.key -out sink.csr \
    -subj /CN=127.0.0.1 >/dev/null 2>&1
  printf 'subjectAltName=IP:127.0.0.1\n' > san.ext
  openssl x509 -req -in sink.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
    -extfile san.ext -out sink.pem >/dev/null 2>&1
fi
for ns in A B; do
  ip netns exec $ns nohup "$BIN/linelab" smtp-sink 127.0.0.1:2525 sink.pem sink.key "$LAB/sink$ns" > sink$ns.log 2>&1 &
done
sleep 0.5
ip netns exec A ping -c1 -W1 10.0.0.2 >/dev/null 2>&1 && echo "link up" || echo "no ping (fine if ping is missing)"
