#!/usr/bin/env bash
# Clean-machine reproducibility check, in the sense of Vangala, Adibifar, Gehani and
# Malik, "AI-Generated Code Is Not Reproducible (Yet)" (arXiv 2512.22387): does every
# component build and pass its tests on a fresh OS with only what the repository declares?
#
#   scripts/reproduce_clean_env.sh            build repro/Dockerfile, run the check inside it
#   scripts/reproduce_clean_env.sh --inside   run the check on this machine (what the container runs)
#   scripts/reproduce_clean_env.sh --refresh-lock
#                                             rebuild clients/python/requirements-dev.lock
#
# Writes provenance/clean_env_run.json (toolchains, step results, dependency layers)
# and provenance/clean_env_run.log. Extra `docker build` and `docker run` flags, such
# as a proxy or a mirror base image, go in REPRO_BUILD_ARGS and REPRO_RUN_ARGS.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-docker}"

if [ "$MODE" = docker ]; then
  mkdir -p "$ROOT/provenance"
  # shellcheck disable=SC2086  # the ARGS variables hold several flags on purpose
  docker build ${REPRO_BUILD_ARGS:-} -t aliaszero-repro "$ROOT/repro"
  # shellcheck disable=SC2086
  exec docker run --rm ${REPRO_RUN_ARGS:-} -v "$ROOT":/src:ro -v "$ROOT/provenance":/out aliaszero-repro \
    bash /src/scripts/reproduce_clean_env.sh --inside
fi

if [ "$MODE" = --refresh-lock ]; then
  venv="$(mktemp -d)/venv"
  python3 -m venv "$venv"
  "$venv/bin/pip" install -q --upgrade pip
  "$venv/bin/pip" install -q -e "$ROOT/clients/python[django,fastapi,flask,test]"
  setuptools_now=$(python3 -c 'import json,urllib.request;print(json.load(urllib.request.urlopen("https://pypi.org/pypi/setuptools/json"))["info"]["version"])')
  { sed -n '/^#/p' "$ROOT/clients/python/requirements-dev.lock"
    "$venv/bin/pip" list --format=freeze | grep -iE '^pip=='
    echo "setuptools==$setuptools_now"
    "$venv/bin/pip" freeze --exclude-editable | grep -viE '^(aliaszero|pip|setuptools)=='
  } > "$ROOT/clients/python/requirements-dev.lock.new"
  mv "$ROOT/clients/python/requirements-dev.lock.new" "$ROOT/clients/python/requirements-dev.lock"
  echo "wrote clients/python/requirements-dev.lock"
  exit 0
fi

[ "$MODE" = --inside ] || { echo "usage: $0 [--inside|--refresh-lock]" >&2; exit 2; }

# Work on a copy, so the run never writes node_modules or venvs into the checkout.
OUT="${REPRO_OUT:-/out}"
[ -d "$OUT" ] || OUT="$ROOT/provenance"
mkdir -p "$OUT"
WORK="$(mktemp -d)/aliaszero"
cp -a "$ROOT" "$WORK"
cd "$WORK"
git config --global --add safe.directory "$WORK" 2>/dev/null || true
rm -rf ci-logs provenance

exec > >(sed -u -E "s|$WORK/||g; s|/tmp/[^ :,]*|<tmp>|g" | tee "$OUT/clean_env_run.log") 2>&1

set +e
bash scripts/ci.sh
ci_status=$?
set -e
python3 scripts/dep_layers.py "$WORK/dep_layers.json"

python3 - "$WORK" "$OUT/clean_env_run.json" "$ci_status" <<'PY'
import glob, json, platform, re, subprocess, sys
work, out, status = sys.argv[1], sys.argv[2], int(sys.argv[3])
def cmd(*c):
    try:
        return subprocess.run(c, capture_output=True, text=True, cwd=work).stdout.strip()
    except FileNotFoundError:
        return None
log = open(sorted(glob.glob(f"{work}/ci-logs/*.log"))[-1]).read()
steps = re.findall(r"^(PASS|FAIL)  (\[[^\]]+\] .+?)(?:  \d+s)?$", log, re.M)
os_release = dict(l.split("=", 1) for l in open("/etc/os-release").read().split("\n") if "=" in l)
apt = cmd("dpkg-query", "-W", "-f=${Package}=${Version}\n", "python3.10", "python3-venv", "git", "curl", "ca-certificates") or ""
json.dump({
    "commit": cmd("git", "rev-parse", "HEAD"),
    "uncommitted_changes": bool(cmd("git", "status", "--porcelain", "--untracked-files=no", "--", ".", ":!provenance")),
    "os": os_release.get("PRETTY_NAME", "").strip('"'),
    "arch": platform.machine(),
    "toolchains": {"go": cmd("go", "env", "GOVERSION"), "node": cmd("node", "--version"),
                   "npm": cmd("npm", "--version"), "python": platform.python_version()},
    "apt_packages": apt.split("\n") if apt else [],
    "ci_exit": status,
    "steps": [{"result": r, "step": s} for r, s in steps],
    "steps_passed": sum(r == "PASS" for r, _ in steps), "steps_total": len(steps),
    "dependency_layers": json.load(open(f"{work}/dep_layers.json")),
}, open(out, "w"), indent=1)
print(f"wrote {out}: {sum(r == 'PASS' for r, _ in steps)}/{len(steps)} steps passed, ci exit {status}")
PY
exit "$ci_status"
