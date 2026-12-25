#!/usr/bin/env bash
# Install AliasZero on a Linux server with systemd, in one command, from a
# clean checkout of this repository:
#
#   git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
#   sudo ./deploy/install.sh --domain example.com \
#     --alias "Example Support <support@example.com>" \
#     --alias "Founder <founder@example.com>" \
#     --owners "you@gmail.com, you@proton.me" \
#     --inbox "founder@example.com=you@work.example"
#
# It builds the binary, creates the aliaszero user, writes /etc/aliaszero/env
# with a new shared secret, puts the database key in an encrypted system
# credential (or a root-owned file where systemd-creds is missing), installs
# and starts the systemd service, and runs the doctor. Secrets are never
# printed.
#
# Outgoing mail goes one of three ways (docs-src/sending.md has all three):
#   SMTP relay   the default. An SMTP account such as Resend sends for you,
#                as in 1.x. The installer asks for the SMTP password without
#                showing it, or reads it from ALIASZERO_SMTP_PASSWORD.
#   own server   --send direct. AliasZero delivers each mail itself on port
#                25 and signs it with its own DKIM key, which this makes.
#   exit server  --send direct on a host that blocks port 25 (most big clouds
#                do). Rent a small VPS that allows it and carry port 25 to it
#                over WireGuard (no option needed here) or give --socks5.
#
# A second run keeps /etc/aliaszero/env and the database and only rebuilds.
# On a 1.x install it also moves the database key away from the database. The
# old key file stays until you remove it (docs/RECOVERY.md), so the 1.x binary
# can still start if you go back.
# It never touches Cloudflare, DNS or your web server: it prints the Caddy
# block and the Cloudflare steps that are left for you.
#
# Options:
#   --domain D            the domain of the support addresses
#   --alias "N <a@D>"     a support address as customers see it. Give it once
#                         for each address, as many as you need
#   --owners "a, b"       the mailboxes you reply from
#   --inbox "a@D=m"       give one support address its own mailbox (several
#                         mailboxes: "a@D=m1,m2"). Give it once per address.
#                         Addresses without one use --owners and --forward-to
#   --forward-to ADDR     where customer mail goes (default: the first owner)
#   --send MODE           relay (default) or direct. To keep the relay as a
#                         fallback, add ALIASZERO_DKIM_KEY to a relay install
#   --smtp-host H         relay: default smtp.resend.com
#   --smtp-port P         relay: 465 or 587, default 465, or another port your
#                         service names, such as 2525 where 465 and 587 are blocked
#   --smtp-user U         relay: default resend
#   --ehlo-name NAME      direct: the name given in EHLO, the reverse DNS name
#                         of the IP mail leaves from (default: --domain)
#   --socks5 HOST:PORT    direct: send port 25 through a SOCKS5 proxy on an
#                         exit server
#   --pgp-key FILE        your PGP public key: forwards are encrypted to it
#   --wkd                 encrypt replies to customers who publish a key
#   --relay-key           give the relay its own key, published for your
#                         support and reply addresses (see the Caddyfile snippet)
#   --recovery-key FILE   the public half of a recovery key you made on your own
#                         computer (aliaszero key recovery-new). Turns on signed,
#                         sealed backups and the recovery copy of the key
#
# ALIASZERO_COMMIT=<full commit id> refuses to build unless the checkout is
# at that commit. The commit that was built is always printed.
set -euo pipefail

die() { echo "install: $*" >&2; exit 1; }

DOMAIN="" ALIASES=() INBOXES=() OWNERS="" FORWARD="" PGP_KEY="" WKD=off RELAY_KEY=off RECOVERY_KEY=""
SEND=relay SMTP_HOST=smtp.resend.com SMTP_PORT=465 SMTP_USER=resend
EHLO_NAME="" SOCKS5=""
DKIM=/etc/aliaszero/dkim.pem
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN=${2:?}; shift 2 ;;
    --alias) ALIASES+=("${2:?}"); shift 2 ;;
    --inbox) INBOXES+=("${2:?}"); shift 2 ;;
    --owners) OWNERS=${2:?}; shift 2 ;;
    --forward-to) FORWARD=${2:?}; shift 2 ;;
    --send) SEND=${2:?}; shift 2 ;;
    --smtp-host) SMTP_HOST=${2:?}; shift 2 ;;
    --smtp-port) SMTP_PORT=${2:?}; shift 2 ;;
    --smtp-user) SMTP_USER=${2:?}; shift 2 ;;
    --ehlo-name) EHLO_NAME=${2:?}; shift 2 ;;
    --socks5) SOCKS5=${2:?}; shift 2 ;;
    --pgp-key) PGP_KEY=${2:?}; shift 2 ;;
    --wkd) WKD=on; shift ;;
    --relay-key) RELAY_KEY=on; shift ;;
    --recovery-key) RECOVERY_KEY=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,62p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "run as root: sudo $0 ..."
command -v systemctl >/dev/null || die "systemd is required"
# sudo resets PATH, so Go installed the go.dev way in /usr/local/go/bin is
# not found by name. Look there before giving up.
if ! command -v go >/dev/null && [ -x /usr/local/go/bin/go ]; then
  PATH=/usr/local/go/bin:$PATH
fi
command -v go >/dev/null || die "Go is required (https://go.dev/dl/), the version in go.mod or newer"
command -v git >/dev/null || die "git is required"

SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$SRC"
HEAD_ID=$(git rev-parse HEAD)
if [ -n "${ALIASZERO_COMMIT:-}" ]; then
  [[ "$ALIASZERO_COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "ALIASZERO_COMMIT must be a full 40-character commit id"
  [ "$HEAD_ID" = "$ALIASZERO_COMMIT" ] || die "the checkout is at $HEAD_ID, not ALIASZERO_COMMIT $ALIASZERO_COMMIT"
fi
[ -z "$(git status --porcelain)" ] || die "the checkout has local changes, install from a clean checkout"
# Only release tags (v1.2.3), not module tags such as clients/go/v1.5.0.
VERSION=$(git describe --tags --match 'v[0-9]*' --always 2>/dev/null || echo dev)
VERSION=${VERSION#v}
echo "building commit $HEAD_ID (version $VERSION)"

# The binary is built in a private temporary directory, never a fixed /tmp path.
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o "$TMPD/aliaszero" ./cmd/aliaszero >"$TMPD/build.log" 2>&1 \
  || {
    tail -25 "$TMPD/build.log"
    grep -q 'GOTOOLCHAIN=local' "$TMPD/build.log" \
      && die "this Go is older than go.mod needs and is set not to download a newer one. Install Go from https://go.dev/dl/ or run with GOTOOLCHAIN=auto"
    die "build failed"
  }
install -m 0755 -o root -g root "$TMPD/aliaszero" /usr/local/bin/aliaszero

id aliaszero >/dev/null 2>&1 || useradd --system --home /var/lib/aliaszero --shell /usr/sbin/nologin aliaszero
install -d -m 0750 -o root -g aliaszero /etc/aliaszero
install -d -m 0750 -o aliaszero -g aliaszero /var/lib/aliaszero

ENV=/etc/aliaszero/env
# One KEY=value per line, read as plain text the way systemd reads it. A value
# with a line break could add a setting of its own, so it stops the install.
put() {
  case "$2" in *$'\n'* | *$'\r'*) die "$1 must be on one line" ;; esac
  printf '%s=%s\n' "$1" "$2"
}
if [ -f "$ENV" ]; then
  echo "keeping $ENV"
else
  [ -n "$DOMAIN" ] && [ "${#ALIASES[@]}" -gt 0 ] && [ -n "$OWNERS" ] || die "the first run needs --domain, at least one --alias, and --owners"
  case "$SEND" in
    relay)
      [ -z "$SOCKS5" ] || die "--socks5 only applies to --send direct"
      # Any port the service names: AliasZero always requires TLS, from the
      # start on 465 and the ports internal/provider knows, STARTTLS on others.
      [[ "$SMTP_PORT" =~ ^[1-9][0-9]{0,4}$ ]] && (( SMTP_PORT <= 65535 )) || die "--smtp-port must be a port number such as 465, 587 or 2525"
      PASS=${ALIASZERO_SMTP_PASSWORD:-}
      if [ -z "$PASS" ]; then
        [ -t 0 ] || die "set ALIASZERO_SMTP_PASSWORD, or run in a terminal to type it"
        read -rsp "SMTP password (for Resend, an API key with sending access): " PASS; echo
        [ -n "$PASS" ] || die "the SMTP password is empty"
      fi ;;
    direct) ;;
    *) die "--send must be relay or direct" ;;
  esac
  umask 0027
  {
    # init writes a fresh secret and the domain, address, owner and inbox
    # lines, and checks them the way the service will read them.
    INIT=(--domain "$DOMAIN" --owners "$OWNERS")
    for a in "${ALIASES[@]}"; do INIT+=(--alias "$a"); done
    for i in "${INBOXES[@]}"; do INIT+=(--inbox "$i"); done
    /usr/local/bin/aliaszero init "${INIT[@]}" | grep -v '^ALIASZERO_SMTP_'
    [ -z "$FORWARD" ] || put ALIASZERO_FORWARD_TO "$FORWARD"
    if [ "$SEND" = relay ]; then
      put ALIASZERO_SMTP_HOST "$SMTP_HOST"
      put ALIASZERO_SMTP_PORT "$SMTP_PORT"
      put ALIASZERO_SMTP_USERNAME "$SMTP_USER"
      put ALIASZERO_SMTP_PASSWORD "$PASS"
    else
      put ALIASZERO_SEND direct
      put ALIASZERO_DKIM_KEY "$DKIM"
      [ -z "$EHLO_NAME" ] || put ALIASZERO_EHLO_NAME "$EHLO_NAME"
      [ -z "$SOCKS5" ] || put ALIASZERO_SOCKS5 "$SOCKS5"
    fi
  } >"$TMPD/env"
  unset PASS
  if [ -n "$PGP_KEY" ]; then
    install -m 0640 -o root -g aliaszero "$PGP_KEY" /etc/aliaszero/owner.asc
    { put ALIASZERO_PGP on; put ALIASZERO_PGP_OWNER_KEY /etc/aliaszero/owner.asc; } >>"$TMPD/env"
  fi
  if [ "$WKD" = on ]; then
    grep -q '^ALIASZERO_PGP=on' "$TMPD/env" || put ALIASZERO_PGP on >>"$TMPD/env"
    put ALIASZERO_PGP_WKD on >>"$TMPD/env"
  fi
  if [ "$RELAY_KEY" = on ]; then
    grep -q '^ALIASZERO_PGP=on' "$TMPD/env" || put ALIASZERO_PGP on >>"$TMPD/env"
    put ALIASZERO_PGP_RELAY_KEY on >>"$TMPD/env"
  fi
  install -m 0640 -o root -g aliaszero "$TMPD/env" "$ENV"
  echo "wrote $ENV (secret and SMTP password not shown)"
fi

# Own server and exit server sign with their own DKIM key. A second run keeps
# it. The SMTP relay signs for you, so it needs none.
if grep -qi '^ALIASZERO_SEND=direct' "$ENV"; then
  DKIM_PATH=$(sed -n 's/^ALIASZERO_DKIM_KEY=//p' "$ENV" | tail -1)
  DKIM_PATH=${DKIM_PATH:-$DKIM}
  grep -q '^ALIASZERO_DKIM_KEY=' "$ENV" || put ALIASZERO_DKIM_KEY "$DKIM_PATH" >>"$ENV"
  umask 0027
  /usr/local/bin/aliaszero dkim-key --env "$ENV" "$DKIM_PATH" >"$TMPD/dkim.txt"
  chown root:aliaszero "$DKIM_PATH" && chmod 0640 "$DKIM_PATH"
  OUTGOING="Outgoing mail (own server or exit server). Publish the DKIM record:
$(sed 's/^/   /' "$TMPD/dkim.txt")
   Then, for the IP that mail leaves from (this server, or your exit server):
   add it to each domain's SPF record, set its reverse DNS to the EHLO name,
   and check that port 25 is open: sudo aliaszero doctor
   If port 25 is blocked here, see docs-src/sending.md, \"Exit server\". Until
   it is open, replies wait in the queue (sudo aliaszero queue) for 4 days."
else
  OUTGOING="Outgoing mail (SMTP relay). Add the sending domain in your SMTP
   provider and publish the DKIM and SPF records it shows. The doctor checks
   them: sudo aliaszero doctor"
fi

# The recovery key is a public key, so the service may read it.
if [ -n "$RECOVERY_KEY" ]; then
  head -1 "$RECOVERY_KEY" | grep -q '^aliaszero recovery-public ' || die "$RECOVERY_KEY is not a recovery public key (make one with: aliaszero key recovery-new)"
  install -m 0644 -o root -g root "$RECOVERY_KEY" /etc/aliaszero/recovery.pub
  grep -q '^ALIASZERO_RECOVERY_PUBLIC_KEY=' "$ENV" || put ALIASZERO_RECOVERY_PUBLIC_KEY /etc/aliaszero/recovery.pub >>"$ENV"
fi

# Settings errors stop here, before the service starts.
runuser -u aliaszero -- /usr/local/bin/aliaszero check --env "$ENV" >/dev/null || die "the settings in $ENV need fixing, see above"
install -m 0644 deploy/aliaszero.service /etc/systemd/system/aliaszero.service
systemctl daemon-reload
systemctl enable -q aliaszero

# The database key. A new install gets a new key. A 1.x install has its key
# copied away from the database, and a second run finds it already moved.
DB=$(sed -n 's/^ALIASZERO_DB_PATH=//p' "$ENV" | tail -1)
DB=${DB:-/var/lib/aliaszero/aliaszero.db}
LEGACY=$(dirname "$DB")/aliaszero.key
DROPIN=/etc/systemd/system/aliaszero.service.d/10-aliaszero-data-key.conf
HAD_DROPIN=no
[ -e "$DROPIN" ] && HAD_DROPIN=yes
if [ -e "$DB" ] || [ -e "$LEGACY" ] || [ -e /etc/aliaszero/data-key.cred ] || [ -e /etc/aliaszero/data.key ]; then
  /usr/local/bin/aliaszero key migrate --env "$ENV" || die "the database key could not be moved, nothing was changed"
else
  /usr/local/bin/aliaszero key init --env "$ENV" || die "the database key could not be made"
fi

started() {
  systemctl restart aliaszero
  for _ in $(seq 1 20); do
    curl -fsS http://127.0.0.1:8090/healthz >/dev/null 2>&1 && break
    sleep 0.5
  done
  systemctl is-active -q aliaszero
}
if ! started; then
  journalctl -u aliaszero -n 20 --no-pager
  # The 1.x key file is still there, so the service can go back to it while
  # you look at what went wrong. Mail keeps flowing.
  if [ "$HAD_DROPIN" = no ] && [ -e "$DROPIN" ] && [ -e "$LEGACY" ]; then
    rm -f "$DROPIN"
    # The service reads the credential file only through systemd, so it is
    # set aside too. Running this script again tries the move once more.
    mv -f /etc/aliaszero/data-key.cred /etc/aliaszero/data-key.cred.unused
    systemctl daemon-reload
    started && die "the service did not start with the encrypted credential, so it is running on the old key file again. See the lines above and docs/RECOVERY.md"
  fi
  die "the service did not start"
fi

# The doctor runs as root, because only root can open the encrypted credential.
if ! /usr/local/bin/aliaszero doctor --env "$ENV"; then
  systemctl stop aliaszero
  die "the doctor found a FAIL line, so the service was stopped. Fix it and run this again."
fi

# The Caddy block, with Cloudflare's current address ranges filled in when
# they can be read. Nothing is written to your Caddyfile.
RANGES="<Cloudflare ranges from https://www.cloudflare.com/ips-v4/ and https://www.cloudflare.com/ips-v6/>"
if v4=$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4/ 2>/dev/null) && v6=$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v6/ 2>/dev/null); then
  RANGES=$(printf '%s %s' "$v4" "$v6" | tr -s '[:space:]' ' ' | sed 's/ $//')
fi
cat <<EOF

installed aliaszero $(/usr/local/bin/aliaszero version), commit $HEAD_ID

$(if grep -q '^ALIASZERO_RECOVERY_PUBLIC_KEY=' "$ENV"; then
  echo "Backups and the recovery copy of the database key are sealed to your"
  echo "recovery key. Keep its private half off this server. Keep the backup signer"
  echo "with it, so a restore can check where a backup came from:"
  echo "  sudo aliaszero key show-signer --out signer.pub"
else
  echo "There is no recovery key yet, so there are no backups and no recovery copy"
  echo "of the database key. Without the key the database can't be read. On your"
  echo "own computer run: aliaszero key recovery-new --out recovery.key"
  echo "then copy recovery.key.pub here and run this again with:"
  echo "  --recovery-key recovery.key.pub"
  echo "docs/RECOVERY.md has every step."
fi)

What is left is yours to do. Nothing below has been changed.

0. $OUTGOING

1. In your site's block in the Caddyfile, above any catch-all handle:

$(sed -n '/^@aliaszero/,$p' deploy/Caddyfile.snippet | sed "s|CLOUDFLARE_RANGES|$RANGES|")

   Then: caddy validate --config /etc/caddy/Caddyfile && systemctl reload caddy

2. Deploy the Email Worker and give it the same secret. From this checkout:
     cd $SRC/workers/inbound && cp wrangler.toml.example wrangler.toml
   Set ALIASZERO_URL in wrangler.toml to https://<your domain>/aliaszero/inbound,
   then:
     npx wrangler@4.171.0 deploy
     sudo sed -n 's/^ALIASZERO_SECRET=//p' $ENV | npx wrangler@4.171.0 secret put ALIASZERO_SECRET

3. In Cloudflare Email Routing, send every support address to the Worker
   (one rule each: support@, founder@, sales@ and so on), turn on Subaddressing and add a reply@ rule to the Worker, so reply+<token>@
   matches it. docs/SETUP.md has every step, and docs/DEPLOY_CHECKLIST.md the
   settings to check before real mail goes through.
EOF
