#!/bin/bash
# Sets up the scan machine (Ubuntu or Debian), once, as root:
#   sudo bash setup.sh
# It installs Docker and gVisor from their own package sources, builds the
# room, and rebuilds it every week so its document reader stays current.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
apt-get update
apt-get install -y ca-certificates curl gnupg docker.io
curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
	>/etc/apt/sources.list.d/gvisor.list
apt-get update
apt-get install -y runsc
runsc install
systemctl restart docker
install -d -m 755 /opt/scanroom
install -m 644 "$here/Dockerfile" "$here/convert.py" /opt/scanroom/
install -m 755 "$here/serve.py" /opt/scanroom/
docker build --pull -t aliaszero-scanroom /opt/scanroom
cat >/etc/cron.weekly/aliaszero-scanroom <<'C'
#!/bin/sh
docker build --pull --no-cache -q -t aliaszero-scanroom /opt/scanroom && docker image prune -f >/dev/null
C
chmod 755 /etc/cron.weekly/aliaszero-scanroom
# Proof that the room is locked: a container that can reach the network, or
# that does not run in gVisor, fails the setup.
docker run --rm --runtime=runsc --network=none --entrypoint /usr/bin/python3 aliaszero-scanroom -I -c '
import socket, sys
s = socket.socket(); s.settimeout(3)
try:
    s.connect(("1.1.1.1", 443)); sys.exit("the room can reach the network")
except OSError:
    pass
if "gvisor" not in open("/proc/version").read().lower() and "4.4.0" not in open("/proc/version").read():
    sys.exit("the room does not run in gVisor")
print("scan room ready")'
