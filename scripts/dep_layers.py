#!/usr/bin/env python3
"""Count the dependency layers of each AliasZero component, as defined in
Vangala, Adibifar, Gehani and Malik, "AI-Generated Code Is Not Reproducible
(Yet)", arXiv 2512.22387 (AAAI 2026):

  claimed  D_c  what the component's manifest declares
  working  D_w  D_c plus every package that had to be added before it ran
  runtime  D_r  the full set of packages actually installed (transitive closure)
  delta = |D_w| - |D_c|  (0 means the manifest was complete)
  rho   = |D_r| / |D_c|  (how much the declared set grows once installed)

Per ecosystem:
  Go      D_c = direct `require` lines in go.mod. D_r = `go list -m all` minus
          the main module: the module graph Go resolves and checks with go.sum.
  npm     D_c = dependencies + devDependencies, which is everything `npm ci`
          installs for the documented build and test steps. D_r = the
          package-lock.json entries that `npm ci` put on disk, counted as
          unique name@version. Run this after `npm ci` in each folder
          (scripts/ci.sh does that).
  Python  D_c = the packages the documented install names. D_w is found the way
          the paper's Algorithm 1 finds it: install D_c in a fresh venv, run the
          component's checks, and on each "No module named X" add that package
          and run again. D_r = `pip freeze` of that venv, minus pip, setuptools
          and the local package under test.

Usage, from the repository root (pip needs network):
  python3 scripts/dep_layers.py OUT.json
"""
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LOCK = os.path.join(ROOT, "clients/python/requirements-dev.lock")
# import name -> PyPI name, for the modules these components import
MODULE_TO_DIST = {"yaml": "PyYAML", "django": "Django", "openapi_spec_validator": "openapi-spec-validator"}
SKIP = {"pip", "setuptools", "wheel", "aliaszero"}


def sh(cmd, cwd=ROOT, env=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd} failed:\n{r.stdout}\n{r.stderr}")
    return r


def layers(claimed, missing, runtime):
    c, w = len(claimed), len(claimed) + len(missing)
    return {
        "claimed": c, "working": w, "runtime": runtime,
        "delta": w - c, "rho": round(runtime / c, 2) if c else None,
        "claimed_set": sorted(claimed), "missing_set": sorted(missing),
    }


# ---- Go --------------------------------------------------------------------
def go_component(path):
    direct = []
    in_block = False
    for line in open(os.path.join(ROOT, path, "go.mod")):
        s = line.strip()
        if s.startswith("require ("):
            in_block = True
            continue
        if in_block and s == ")":
            in_block = False
            continue
        body = s[len("require "):] if s.startswith("require ") and not in_block else (s if in_block else "")
        if body and "// indirect" not in body:
            direct.append(body.split()[0])
    mods = sh(["go", "list", "-m", "all"], cwd=os.path.join(ROOT, path)).stdout.split("\n")[1:]
    return layers(direct, [], len([m for m in mods if m.strip()]))


# ---- npm -------------------------------------------------------------------
def npm_component(path):
    d = os.path.join(ROOT, path)
    pkg = json.load(open(os.path.join(d, "package.json")))
    claimed = list(pkg.get("dependencies", {})) + list(pkg.get("devDependencies", {}))
    lock = json.load(open(os.path.join(d, "package-lock.json")))["packages"]
    installed, prod = set(), set()
    for key, meta in lock.items():
        if "node_modules/" not in key or meta.get("link") or key.startswith("../"):
            continue
        if not os.path.isdir(os.path.join(d, key)):
            continue  # an optional package for another platform
        item = (key.split("node_modules/")[-1], meta.get("version"))
        installed.add(item)
        if not (meta.get("dev") or meta.get("devOptional")):
            prod.add(item)
    out = layers(claimed, [], len(installed))
    out["runtime_without_dev"] = len(prod)
    return out


# ---- Python ----------------------------------------------------------------
def python_component(install_args, checks, cwd, claimed, workdir):
    """Algorithm 1: install, run the checks, add what an ImportError names, repeat."""
    venv = os.path.join(workdir, "venv-" + re.sub(r"\W+", "-", cwd))
    sh([sys.executable, "-m", "venv", venv])
    pip, py = os.path.join(venv, "bin/pip"), os.path.join(venv, "bin/python")
    env = dict(os.environ)
    if os.path.exists(LOCK):
        env["PIP_CONSTRAINT"] = LOCK
    sh([pip, "install", "-q", "--upgrade", "pip"], env=env)
    sh([pip, "install", "-q", *install_args], cwd=os.path.join(ROOT, cwd), env=env)
    missing = []
    for _ in range(10):
        failed = None
        for check in checks:
            r = sh([py if c == "python" else c for c in check], cwd=os.path.join(ROOT, cwd), env=env, check=False)
            if r.returncode:
                failed = r.stdout + r.stderr
                break
        if failed is None:
            break
        m = re.search(r"No module named '?([A-Za-z0-9_]+)", failed)
        if not m:
            raise RuntimeError(f"{cwd}: check failed for a reason other than a missing module:\n{failed[-3000:]}")
        dist = MODULE_TO_DIST.get(m.group(1), m.group(1))
        missing.append(dist)
        sh([pip, "install", "-q", dist], env=env)
    else:
        raise RuntimeError(f"{cwd}: still failing after adding {missing}")
    freeze = sh([pip, "list", "--format=freeze"], env=env).stdout.split()
    runtime = [f for f in freeze if f.split("==")[0].lower() not in SKIP]
    out = layers(claimed, missing, len(runtime))
    out["runtime_set"] = runtime
    return out


def pyproject_claims(extras):
    """Names in [project] dependencies plus the named extras of clients/python/pyproject.toml."""
    text = open(os.path.join(ROOT, "clients/python/pyproject.toml")).read()
    names = set()
    deps = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.M | re.S)
    blocks = [deps.group(1)] if deps else []
    for extra in extras:
        m = re.search(rf"^{extra}\s*=\s*\[(.*?)\]", text, re.M | re.S)
        if m:
            blocks.append(m.group(1))
    for b in blocks:
        for req in re.findall(r'"([^"]+)"', b):
            names.add(re.split(r"[<>=!~\[; ]", req, 1)[0])
    return names


def requirements_claims(path):
    names = set()
    for line in open(os.path.join(ROOT, path)):
        s = line.split("#", 1)[0].strip()
        if not s or s.startswith(("-c", "--constraint", "-r")):
            continue
        s = s.removeprefix("-e").strip()
        names.add("aliaszero" if "clients/python" in s else re.split(r"[<>=!~\[; ]", s, 1)[0])
    return names


def main(out_path):
    result = {
        "relay (Go)": go_component("."),
        "Go client": go_component("clients/go"),
        "Email Worker": layers([], [], 0),  # no manifest: worker.js imports nothing outside the Workers runtime
        "JS client": npm_component("clients/js"),
        "Node example": npm_component("examples/node"),
        "React example": npm_component("examples/react-astryx"),
    }
    with tempfile.TemporaryDirectory() as work:
        openapi_check = ["python", "-c",
                         "from openapi_spec_validator import validate\n"
                         "from openapi_spec_validator.readers import read_from_filename\n"
                         "validate(read_from_filename('../../api/openapi.yaml')[0])"]
        result["Python client"] = python_component(
            ["-e", ".[django,test]"],
            [["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"], openapi_check],
            "clients/python", pyproject_claims(["django", "test"]), work)
        result["Django example"] = python_component(
            ["-r", "requirements.txt"],
            [["python", "manage.py", "check"], ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]],
            "examples/django_site", requirements_claims("examples/django_site/requirements.txt"), work)
    json.dump(result, open(out_path, "w"), indent=1)
    for name, r in result.items():
        rho = "n/a" if r["rho"] is None else f"{r['rho']}x"
        extra = f", added {r['missing_set']}" if r["missing_set"] else ""
        print(f"{name:15} claimed {r['claimed']:3}  working {r['working']:3}  runtime {r['runtime']:4}  "
              f"delta {r['delta']}  rho {rho}{extra}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "dep_layers.json")
