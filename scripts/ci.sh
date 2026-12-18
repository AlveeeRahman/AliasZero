#!/usr/bin/env bash
# Local CI for AliasZero. Runs every check that a GitHub workflow would run,
# on this machine, and writes the full log to ci-logs/.
#
#   scripts/ci.sh            run everything
#   CI_KEEP_GOING=0 ...      stop at the first failing step
#
# Needs: Go (go.mod's version, fetched with GOTOOLCHAIN=auto if older),
# Node 22.22.2 or newer with npm (.nvmrc has the tested version; the test tools
# jsdom 31 and vitest 5 and the Astryx CLI refuse older Node, while the built JS
# client still runs on Node 20.3), Python 3.10 or newer, curl, PHP 8.1 or newer
# with mbstring, Ruby 3.0 or newer, zip. The Laravel check also needs PHP 8.2
# and Composer, and is skipped (and listed as SKIP) without them.
# repro/Dockerfile builds a clean machine with exactly the tested versions.
# Nothing here talks to Cloudflare, an SMTP relay or the VM. The end to end tests
# use cmd/aliaszero-devserver on 127.0.0.1 with a fake mail sender.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
KEEP_GOING="${CI_KEEP_GOING:-1}"
PORT="${CI_DEV_PORT:-8199}"
DEV_URL="http://127.0.0.1:$PORT"
DEV_SECRET="aliaszero-dev-secret-do-not-use-in-production"

mkdir -p ci-logs
LOG="ci-logs/ci-$(date -u +%Y-%m-%d-%H%M%S)Z.log"
WORK="$(mktemp -d)"
DEV_PID=""
cleanup() {
  [ -n "$DEV_PID" ] && kill "$DEV_PID" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

exec > >(tee "$LOG") 2>&1

RESULTS=()
FAILED=0

# counts OUTPUT_FILE prints "passed failed" for the test runner output in the file.
counts() {
  local f="$1" p=0 x=0 m
  if m=$(grep -E '^\s*Tests\s+' "$f" | tail -1) && [ -n "$m" ]; then          # vitest
    p=$(grep -oE '[0-9]+ passed' <<<"$m" | grep -oE '[0-9]+' || echo 0)
    x=$(grep -oE '[0-9]+ failed' <<<"$m" | grep -oE '[0-9]+' || echo 0)
  elif grep -qE '^# pass [0-9]+' "$f"; then                                   # node --test
    p=$(grep -E '^# pass [0-9]+' "$f" | tail -1 | grep -oE '[0-9]+')
    x=$(grep -E '^# fail [0-9]+' "$f" | tail -1 | grep -oE '[0-9]+')
  elif grep -qE '^(=+ )?[0-9]+ (passed|failed|errors?|skipped)\b.* in [0-9.]+s' "$f"; then  # pytest
    m=$(grep -E '^(=+ )?[0-9]+ (passed|failed|errors?|skipped)\b.* in [0-9.]+s' "$f" | tail -1)
    p=$(grep -oE '[0-9]+ passed' <<<"$m" | grep -oE '[0-9]+' || echo 0)
    x=$(grep -oE '[0-9]+ (failed|errors?)' <<<"$m" | awk '{s+=$1} END {print s+0}')
  elif grep -qE '^[0-9]+ passed, [0-9]+ failed' "$f"; then                   # PHP runner
    m=$(grep -E '^[0-9]+ passed, [0-9]+ failed' "$f" | tail -1)
    p=$(grep -oE '^[0-9]+' <<<"$m"); x=$(grep -oE '[0-9]+ failed' <<<"$m" | grep -oE '[0-9]+')
  elif grep -qE '^[0-9]+ runs, [0-9]+ assertions' "$f"; then                  # minitest
    m=$(grep -E '^[0-9]+ runs, [0-9]+ assertions' "$f" | tail -1)
    x=$(grep -oE '[0-9]+ (failures|errors)' <<<"$m" | awk '{s+=$1} END {print s+0}')
    p=$(( $(grep -oE '^[0-9]+' <<<"$m") - x ))
  elif grep -qE '^(--- PASS|--- FAIL)' "$f"; then                              # go test -v
    p=$(grep -cE '^\s*--- PASS' "$f")
    x=$(grep -cE '^\s*--- FAIL' "$f")
  fi
  echo "${p:-0} ${x:-0}"
}

# step PACKAGE NAME COMMAND... runs one step and records the result.
step() {
  local pkg="$1" name="$2"; shift 2
  local out="$WORK/step.out" start end rc
  echo
  echo "=== [$pkg] $name"
  echo "+ $*"
  start=$(date +%s)
  "$@" 2>&1 | tee "$out"
  rc=${PIPESTATUS[0]}
  end=$(date +%s)
  read -r p x < <(counts "$out")
  local tests=""
  [ "$p" != "0" ] || [ "$x" != "0" ] && tests=" (tests: $p passed, $x failed)"
  if [ $rc -eq 0 ]; then
    RESULTS+=("PASS  [$pkg] $name$tests  $((end - start))s")
  else
    RESULTS+=("FAIL  [$pkg] $name$tests  exit $rc")
    FAILED=$((FAILED + 1))
    echo "!!! step failed with exit $rc"
    [ "$KEEP_GOING" = "1" ] || summary
  fi
}

summary() {
  echo
  echo "================ summary ================"
  printf '%s\n' "${RESULTS[@]}" | sort -s -k1,1r
  echo "steps: ${#RESULTS[@]}, failed: $FAILED"
  echo "log: $LOG"
  exit $((FAILED > 0))
}

wp_zip_check() {
  scripts/build-wp-plugin.sh "$WORK/wp" >/dev/null && rm -rf "$WORK/wpx" && mkdir "$WORK/wpx" && (cd "$WORK/wpx" && unzip -q "$WORK/wp/aliaszero-contact.zip") &&
    php -r 'define("ABSPATH", "/"); function add_action() {} function add_filter() {} require $argv[1]; if (!class_exists("AliasZero\\Client")) exit(1); echo "zip loads its bundled client\n";' "$WORK/wpx/aliaszero-contact/aliaszero-contact.php"
}
gofmt_check() { local bad; bad=$(gofmt -l cmd internal clients/go); [ -z "$bad" ] || { echo "not gofmt-clean:"; echo "$bad"; return 1; }; }
in_dir() { local d="$1"; shift; (cd "$d" && "$@"); }
# skip PACKAGE NAME WHY records a step that could not run on this machine.
skip() { echo; echo "=== [$1] $2"; echo "skipped: $3"; RESULTS+=("SKIP  [$1] $2: $3"); }

# gitleaks over every commit, not only the files as they are now. Uses the
# gitleaks on PATH, or builds the pinned version with Go.
secret_scan() {
  local gl=(gitleaks)
  command -v gitleaks >/dev/null || gl=(go run github.com/zricethezav/gitleaks/v8@v8.30.1)
  "${gl[@]}" git --no-banner --redact --config .gitleaks.toml .
}

start_devserver() {
  "$WORK/azdev" -listen "127.0.0.1:$PORT" -secret "$DEV_SECRET" >"$WORK/devserver.log" 2>&1 &
  DEV_PID=$!
  for _ in $(seq 1 50); do
    curl -fsS "$DEV_URL/healthz" >/dev/null 2>&1 && { echo "dev server up on $DEV_URL"; return 0; }
    sleep 0.1
  done
  cat "$WORK/devserver.log"
  return 1
}

no_secret_in_bundle() {
  local hits
  hits=$(grep -rlE "X-AliasZero-Signature|$DEV_SECRET|AliasZeroClient|ALIASZERO_SECRET" examples/react-astryx/dist || true)
  [ -z "$hits" ] || { echo "server-only code found in the browser bundle:"; echo "$hits"; return 1; }
  echo "browser bundle holds no secret, signature header or server client"
}

licences_in_bundle() {
  local f
  for f in astryx-MIT.txt figtree-OFL-1.1.txt; do
    [ -s "examples/react-astryx/dist/licenses/$f" ] || { echo "missing dist/licenses/$f"; return 1; }
  done
  echo "Astryx MIT and Figtree OFL texts are in dist/licenses"
}

echo "AliasZero local CI, $(date -u)"
echo "commit: $(git rev-parse --short HEAD 2>/dev/null) on $(git branch --show-current 2>/dev/null)"
echo "go: $(go version 2>&1)  node: $(node --version)  npm: $(npm --version)  python: $(python3 --version 2>&1)"

# Fail fast on a Node the JavaScript test tools cannot run on, instead of letting
# vitest crash half way through with an unrelated looking error.
node_ok() {
  node -e '
    const [a, b, c] = process.versions.node.split(".").map(Number);
    const at = (x, y, z) => a > x || (a === x && (b > y || (b === y && c >= z)));
    const ok = (a === 22 && at(22, 22, 2)) || (a === 24 && at(24, 15, 0)) || a >= 26;
    if (!ok) { console.error(`Node ${process.versions.node} is too old for the JavaScript tests: use 22.22.2+, 24.15+ or 26+ (.nvmrc has the tested version)`); process.exit(1); }
    console.log(`Node ${process.versions.node} meets the 22.22.2 floor`);'
}

# ---- Toolchain
step repo "node version meets the JavaScript test floor" node_ok

# ---- Secrets and install scripts
step repo "gitleaks over the git history" secret_scan
step repo "install scripts parse" bash -c 'for f; do bash -n "$f" || exit 1; done; echo "$# scripts parse"' _ deploy/install.sh

# ---- Go server and Worker
step go "gofmt" gofmt_check
step go "go vet" go vet ./...
step go "go test" go test -count=1 -v ./...
step go "go build aliaszero" go build -o "$WORK/aliaszero" ./cmd/aliaszero
# Release check: a real reply through the relay, inbound -> reply+ -> out as
# support@, over STARTTLS to a local SMTP server, at the default daily cap.
# It fails on any 4xx or 503 (the 421 senders saw) and checks the cap note.
step release "end-to-end reply through the relay (inbound, reply+, out as support@, cap)" go test -count=1 -v -run 'TestEndToEnd' ./cmd/aliaszero/
# Mail hosting against a real Stalwart server, when one is given (docs-src/mail-hosting.md).
if [ -n "${ALIASZERO_TEST_STALWART_URL:-}" ]; then
  step mailhost "live Stalwart: domain, DKIM, zone, mailboxes, delivery, sending limit" go test -count=1 -v -run 'TestStalwartLive' ./internal/mailhost/
else
  skip mailhost "live Stalwart" "ALIASZERO_TEST_STALWART_URL is not set"
fi
step go "go build devserver" go build -o "$WORK/azdev" ./cmd/aliaszero-devserver
step worker "node --test" in_dir workers/inbound node --test worker.test.mjs
step mta-sts-worker "node --test" in_dir workers/mta-sts node --test worker.test.mjs
# Not a pipeline step: the dev server must keep running in this shell.
echo
echo "=== [go] start dev server"
if start_devserver; then RESULTS+=("PASS  [go] start dev server on $DEV_URL"); else RESULTS+=("FAIL  [go] start dev server"); FAILED=$((FAILED + 1)); fi
export ALIASZERO_DEV_URL="$DEV_URL"

# ---- Go client (its own module, standard library only)
step go-client "go vet" in_dir clients/go go vet ./...
step go-client "go test (+ dev server)" in_dir clients/go go test -count=1 -v ./...
step go-client "go build example" in_dir clients/go go build -o "$WORK/contactform" ./examples/contactform

# ---- TypeScript client (Node and jsdom browser tests)
step js "npm ci" in_dir clients/js npm ci --no-audit --no-fund --ignore-scripts
step js "typecheck" in_dir clients/js npm run -s typecheck
step js "build" in_dir clients/js npm run -s build
step js "tests (node + jsdom + dev server)" in_dir clients/js npm test --silent

# ---- Node and Express example
step node-example "npm ci" in_dir examples/node npm ci --no-audit --no-fund --ignore-scripts
step node-example "tests (node:http + Express + dev server)" in_dir examples/node npm test --silent

# ---- Next.js route handler, built without the secret in its environment
step nextjs-example "npm ci" in_dir examples/nextjs npm ci --no-audit --no-fund --ignore-scripts
step nextjs-example "next build" in_dir examples/nextjs env -u ALIASZERO_SECRET NEXT_TELEMETRY_DISABLED=1 npm run -s build

# ---- Netlify Function (Request in, Response out), called the way Netlify calls it
step netlify-example "npm ci" in_dir examples/netlify npm ci --no-audit --no-fund --ignore-scripts
step netlify-example "tests (function + dev server)" in_dir examples/netlify npm test --silent

# ---- React form on Astryx
step react "npm ci" in_dir examples/react-astryx npm ci --no-audit --no-fund --ignore-scripts
step react "tests (jsdom)" in_dir examples/react-astryx npm test --silent
step react "typecheck + vite build" in_dir examples/react-astryx npm run -s build
# Run on the project folder, not dist: on dist alone the doctor skips its
# check of how the source uses Astryx components.
step react "astryx doctor (source and build)" in_dir examples/react-astryx npx --no-install astryx doctor --built .
step react "licence texts ship in the build" licences_in_bundle
step react "no secret in browser bundle" no_secret_in_bundle

# ---- Python client with its Django, FastAPI and Flask handlers, and the Django
# example, each in its own clean venv.
# Every install is pinned by clients/python/requirements-dev.lock. PIP_CONSTRAINT
# also reaches pip's isolated build of the package, so setuptools is pinned too.
VENV="$WORK/venv"
DJVENV="$WORK/django-venv"
export PIP_CONSTRAINT="$ROOT/clients/python/requirements-dev.lock"
step python "clean venv + install" bash -c "python3 -m venv '$VENV' && '$VENV/bin/pip' install -q --upgrade pip && '$VENV/bin/pip' install -q -e 'clients/python[django,fastapi,flask,test]' && '$VENV/bin/pip' check && '$VENV/bin/python' -c 'import django, fastapi, flask, python_multipart' && '$VENV/bin/pip' list --format=freeze | grep -iE '^(pip|aliaszero|django|fastapi|starlette|flask|werkzeug|pytest|openapi-spec-validator)=='"
step python "pytest clients/python" in_dir clients/python "$VENV/bin/python" -m pytest -q -p no:cacheprovider
# The Django example installs from its own requirements.txt, the way its README says,
# so a package missing from that file fails here.
step django-example "clean venv + requirements.txt" in_dir examples/django_site bash -c "python3 -m venv '$DJVENV' && '$DJVENV/bin/pip' install -q --upgrade pip && '$DJVENV/bin/pip' install -q -r requirements.txt && '$DJVENV/bin/pip' check"
step django-example "manage.py check" in_dir examples/django_site "$DJVENV/bin/python" manage.py check
step django-example "pytest examples/django_site" in_dir examples/django_site "$DJVENV/bin/python" -m pytest -q -p no:cacheprovider
step openapi "validate api/openapi.yaml" "$VENV/bin/python" -c "
from openapi_spec_validator import validate
from openapi_spec_validator.readers import read_from_filename
spec, _ = read_from_filename('api/openapi.yaml')
validate(spec)
print('api/openapi.yaml is a valid OpenAPI', spec['openapi'], 'document')"

# ---- ARC: dkimpy, an outside RFC 8617 implementation pinned by hash, checks
# the ARC set the direct sender adds to forwards.
ARCVENV="$WORK/arc-venv"
step arc "clean venv + pinned dkimpy" bash -c "python3 -m venv '$ARCVENV' && '$ARCVENV/bin/pip' install -q --require-hashes -r scripts/arc_check/requirements.txt && '$ARCVENV/bin/pip' list --format=freeze | grep -iE '^(dkimpy|dnspython)=='"
step arc "dkimpy passes our DKIM signature and ARC seal" env ALIASZERO_TEST_ARC_PYTHON="$ARCVENV/bin/python" go test -count=1 -v -run TestARCSealPassesAnOutsideVerifier ./internal/directsend/

# ---- PHP client, Laravel adapter and WordPress plugin. The client has no
# dependencies, so its tests are plain PHP. The Laravel check installs real
# Illuminate packages from clients/php/tests/laravel/composer.lock.
step php "php tests (+ dev server)" php clients/php/tests/run.php
step platforms "shop and site form mail replayed (+ dev server)" env ALIASZERO_SECRET="$DEV_SECRET" python3 -I scripts/platform_replay.py "$DEV_URL"
step wordpress "plugin files parse" bash -c 'for f in $(find integrations/wordpress -name "*.php"); do php -l "$f" >/dev/null || { echo "$f"; exit 1; }; done; echo "plugin files parse"'
step wordpress "plugin zip builds and loads its client" wp_zip_check
step wordpress "Contact Form 7, WPForms and Gravity Forms hooks (fakes)" php integrations/wordpress/tests/hooks.php
if command -v composer >/dev/null && php -r 'exit(PHP_VERSION_ID >= 80200 ? 0 : 1);'; then
  step laravel "composer install (lock file)" in_dir clients/php/tests/laravel composer install -q --no-interaction --no-progress
  step laravel "adapter on Illuminate (+ dev server)" in_dir clients/php/tests/laravel php smoke.php
else
  skip laravel "adapter on Illuminate" "needs PHP 8.2 or newer and Composer"
fi

# ---- Ruby client and Rack app, standard library and bundled minitest only
step ruby "minitest (+ dev server)" in_dir clients/ruby ruby -w -Ilib -Itest test/test_aliaszero.rb

summary
