#!/bin/bash
# ALIASZERO_SCANROOM_CMD for a scan machine on Azure that is off until it is
# needed. It starts the machine, hands the pipe to serve.py over SSH, and
# switches the machine off when the pipe closes, also after a failure.
#   SCANROOM_VM_ID  /subscriptions/.../virtualMachines/NAME
#   SCANROOM_HOST   its private address
#   SCANROOM_KEYS   a folder with id_ed25519 and known_hosts
# This server's managed identity needs a role of its own on that one machine:
#   Microsoft.Compute/virtualMachines/start/action
#   Microsoft.Compute/virtualMachines/deallocate/action
# Virtual Machine Contributor would also let it run commands there. Don't use it.
set -uo pipefail
VM=${SCANROOM_VM_ID:?} HOST=${SCANROOM_HOST:?} KEYS=${SCANROOM_KEYS:?}
case "$VM" in /subscriptions/*/providers/Microsoft.Compute/virtualMachines/*) ;; *) echo "scanroom: bad SCANROOM_VM_ID" >&2; exit 2 ;; esac
SSH=(ssh -F /dev/null -i "$KEYS/id_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes
	-o UserKnownHostsFile="$KEYS/known_hosts" -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ClearAllForwardings=yes "scanroom@$HOST")
vm() {
	local tok
	tok=$(curl -fsS --max-time 20 -H Metadata:true "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F" |
		sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
	[ -n "$tok" ] || { echo "scanroom: no token" >&2; return 1; }
	# The token goes in on stdin, so it never shows in the process list.
	printf 'header = "Authorization: Bearer %s"\n' "$tok" |
		curl -fsS --max-time 60 -K - -X POST -H "Content-Length: 0" "https://management.azure.com$VM/$1?api-version=2024-07-01" >/dev/null
}
off() {
	# Another job may be using the machine (SCANROOM_BUSY_CHECK in setup.sh).
	# It switches the machine off itself.
	"${SSH[@]}" busy </dev/null 2>/dev/null && return
	vm deallocate || echo "scanroom: the machine was not switched off" >&2
}
vm start || exit 1
trap off EXIT
for _ in $(seq 1 40); do
	"${SSH[@]}" ready </dev/null 2>/dev/null && { "${SSH[@]}" scan; exit $?; }
	sleep 5
done
echo "scanroom: the machine did not answer" >&2
exit 1
