#!/usr/bin/env bash
# Sealed lab: namespaces A (example.net, 11.0.0.1) and B (example.org, 11.0.0.2)
# on a veth pair, each with its own signed-DNS stand-in, SMTP sink and TLS front.
set -euo pipefail
L=${LAB:-/tmp/seallab/run}
B=${BIN:-/tmp/seallab/bin}
mkdir -p $L; cd $L
for ns in A B; do ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null || true; ip netns del $ns 2>/dev/null || true; done
sleep 0.3
ip netns add A; ip netns add B
ip link add vA type veth peer name vB
ip link set vA netns A; ip link set vB netns B
ip -n A addr add 11.0.0.1/24 dev vA; ip -n B addr add 11.0.0.2/24 dev vB
for ns in A B; do ip -n $ns link set lo up; done
ip -n A link set vA up; ip -n B link set vB up
if [ ! -f ca.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -keyout ca.key -out ca.pem -subj /CN=lab-ca >/dev/null 2>&1
  mk() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout $1.key -out $1.csr -subj /CN=$2 >/dev/null 2>&1
         printf "subjectAltName=$3\n" > $1.ext
         openssl x509 -req -in $1.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile $1.ext -out $1.pem >/dev/null 2>&1; }
  mk sink 127.0.0.1 IP:127.0.0.1
  mk frontA aliaszero.example.net DNS:aliaszero.example.net
  mk frontB aliaszero.example.org DNS:aliaszero.example.org
fi
for ns in A B; do
  mkdir -p /etc/netns/$ns sink$ns; touch ctl$ns
  echo "nameserver 127.0.0.1" > /etc/netns/$ns/resolv.conf
  ip netns exec $ns nohup $B/seallab dns 127.0.0.1:53 $L/zone $L/ctl$ns > dns$ns.log 2>&1 &
  ip netns exec $ns nohup $B/linelab smtp-sink 127.0.0.1:2525 sink.pem sink.key $L/sink$ns > smtp$ns.log 2>&1 &
done
ip netns exec A nohup $B/seallab front 11.0.0.1:443 frontA.pem frontA.key http://127.0.0.1:8090 > frontA.log 2>&1 &
ip netns exec B nohup $B/seallab front 11.0.0.2:443 frontB.pem frontB.key http://127.0.0.1:8090 > frontB.log 2>&1 &
sleep 0.5
