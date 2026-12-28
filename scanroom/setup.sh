#!/bin/bash
# Sets up the scan machine (Ubuntu or Debian), once, as root:
#   sudo bash setup.sh 'ssh-ed25519 AAAA... mail-server' 10.0.0.4
# The two words are the mail server's public SSH key and its address. The key
# then opens three commands on this machine and nothing else: no shell, no
# files, no forwarding, and only from that address.
# When another job shares this machine, set SCANROOM_BUSY_CHECK to a command
# that succeeds while that job runs, so the mail server leaves the machine on:
#   sudo SCANROOM_BUSY_CHECK='pgrep -f my-other-job' bash setup.sh ...
# The key's line in authorized_keys reads, for a key added by hand:
#   restrict,from="10.0.0.4",command="/opt/scanroom/door" ssh-ed25519 AAAA...
# and the door runs "sudo -n /opt/scanroom/serve.py" and nothing else.
# It installs Docker and gVisor from their own package sources, builds the
# room, and rebuilds it every week so its document reader stays current.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
key=${1:?the public SSH key of the mail server} from=${2:?the address of the mail server}
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9@._-]+)?$ ]] || { echo "the key must be one ssh-ed25519 line" >&2; exit 1; }
[[ "$from" =~ ^[0-9a-fA-F.:]+$ ]] || { echo "the address must be an IP address" >&2; exit 1; }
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
# A user of its own that can do nothing but start serve.py.
id scanroom >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/scanroom --shell /bin/sh scanroom
cat >/opt/scanroom/door <<'D'
#!/bin/sh
# The only thing the mail server's key can run.
case "${SSH_ORIGINAL_COMMAND:-}" in
ready) exit 0 ;;
busy) [ -x /opt/scanroom/busy-check ] && exec /opt/scanroom/busy-check; exit 1 ;;
scan) exec sudo -n /opt/scanroom/serve.py ;;
*) logger -p auth.warning -t scanroom "refused a command from ${SSH_CLIENT%% *}"; exit 1 ;;
esac
D
chmod 755 /opt/scanroom/door
rm -f /opt/scanroom/busy-check
if [ -n "${SCANROOM_BUSY_CHECK:-}" ]; then
	printf '#!/bin/sh\n%s >/dev/null 2>&1\n' "$SCANROOM_BUSY_CHECK" >/opt/scanroom/busy-check
	chmod 755 /opt/scanroom/busy-check
fi
# sudo lets the user start serve.py with no arguments, and nothing else.
rm -f /etc/sudoers.d/scanroom
echo 'scanroom ALL=(root) NOPASSWD: /opt/scanroom/serve.py ""' >/etc/sudoers.d/aliaszero-scanroom
chmod 440 /etc/sudoers.d/aliaszero-scanroom
visudo -cq
install -d -m 755 -o root -g root /var/lib/scanroom /var/lib/scanroom/.ssh
printf 'restrict,from="%s",command="/opt/scanroom/door" %s\n' "$from" "$key" >/var/lib/scanroom/.ssh/authorized_keys
chmod 644 /var/lib/scanroom/.ssh/authorized_keys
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
