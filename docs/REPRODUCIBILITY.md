# Reproducibility

Every AliasZero component builds and passes its tests on a clean Ubuntu 22.04 machine, using only what this repository declares. This page shows how that was checked, what failed before, and what changed.

The method follows Vangala, Adibifar, Gehani and Malik, ["AI-Generated Code Is Not Reproducible (Yet)"](https://arxiv.org/abs/2512.22387) (AAAI 2026). The paper starts each project on a fresh OS-only machine, follows the README, and counts a project as working only if it runs with its declared dependencies. It then measures three dependency layers:

| Layer | Meaning |
| --- | --- |
| Claimed (D_c) | what the manifest declares |
| Working (D_w) | D_c plus every package that had to be added before it ran |
| Runtime (D_r) | everything actually installed, the full transitive closure |

`delta = D_w - D_c` is how many packages the manifest forgot (0 is complete). `rho = D_r / D_c` is how much the declared set grows once installed.

## Run it yourself

```
scripts/reproduce_clean_env.sh
```

It needs Docker. It builds [`repro/Dockerfile`](../repro/Dockerfile) (Ubuntu 22.04 pinned by digest, Go 1.27.4 and Node 22.23.5 checked by SHA-256, Ubuntu's Python 3.10), copies the repository into it, runs `scripts/ci.sh`, counts the dependency layers with [`scripts/dep_layers.py`](../scripts/dep_layers.py), and writes [`provenance/clean_env_run.json`](../provenance/clean_env_run.json) and its log. `--inside` runs the same check on the current machine.

## Results

Measured on December 6, 2026 in a fresh container from `ubuntu:22.04@sha256:b000e69a…cdb`. "Before" is `main` at `b870c98`, run with Node 20.20.2, which meets the Node 20.3 the docs asked for. "After" is this change, run with the pinned Node 22.23.5.

### Does each component work out of the box?

| Component | Before | After |
| --- | --- | --- |
| Relay (Go) | pass | pass |
| Email Worker | pass | pass |
| Go client | pass | pass |
| JS client | **fail**: tests crash on Node 20, and the README's `npm run build` fails without `npm ci` first | pass |
| Node example | pass | pass |
| React example | **fail**: tests and `astryx doctor` refuse Node 20 | pass |
| Python client | pass, but its OpenAPI check needed a package declared nowhere | pass |
| Django example | **fail**: `requirements.txt` leaves out pytest, so its tests cannot run | pass |

5 of 8 components worked before, 8 of 8 after. `scripts/ci.sh` went from 26 of 29 steps on Node 20.20.2 to 31 of 31 on Node 22.23.5. The two new steps check the Node version and install the Django example from its own `requirements.txt`.

### Dependency layers

| Component | D_c before | D_w before | delta before | D_c after | D_w after | delta after | D_r | rho before | rho after |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Relay (Go) | 4 | 4 | 0 | 4 | 4 | 0 | 43 | 10.75 | 10.75 |
| Email Worker | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a |
| Go client | 0 | 0 | 0 | 0 | 0 | 0 | 0 | n/a | n/a |
| JS client | 4 | 4 | 0 | 4 | 4 | 0 | 69 | 17.25 | 17.25 |
| Node example | 2 | 2 | 0 | 2 | 2 | 0 | 65 | 32.5 | 32.5 |
| React example | 17 | 17 | 0 | 17 | 17 | 0 | 230 | 13.53 | 13.53 |
| Python client | 2 | 3 | **1** | 3 | 3 | 0 | 30 | 15.0 | 10.0 |
| Django example | 1 | 2 | **1** | 2 | 2 | 0 | 11 | 11.0 | 5.5 |

How each column is counted:

- **Go:** D_c is the direct `require` lines in `go.mod`. D_r is `go list -m all` without the main module, the module graph Go checks against `go.sum`. Only 13 of the relay's 43 modules hold packages that its programs actually import.
- **npm:** D_c is `dependencies` plus `devDependencies`, because `npm ci` installs both for the documented build and test steps. D_r is the lock file entries `npm ci` put on disk on Linux x86-64, counted once per name and version. The JS client has no runtime dependencies (0 without dev packages). The React page ships 13.
- **Python:** D_w is found the way the paper's Algorithm 1 finds it: install the declared set in a fresh venv, run the checks, and add whatever a `No module named` error names. Before this change that added `openapi-spec-validator` to the Python client and `pytest` to the Django example. D_r is `pip freeze` without pip, setuptools and the `aliaszero` package itself.
- **Worker:** `worker.js` imports nothing, and its tests use only Node's built-in test runner.

rho went down for Python and Django only because the manifests now declare what was already needed. The installed sets did not change.

## What was wrong and what changed

| Paper's failure class | Finding | Evidence | Fix |
| --- | --- | --- | --- |
| Environment: wrong toolchain claim | Docs, `ci.sh` and `engines` said Node 20.3. The locked test tools need more: jsdom 31.0.1 and w3c-xmlserializer 6 need `^22.22.2 \|\| ^24.15.0 \|\| >=26`, undici 8.14 needs 22.19, the Astryx CLI needs 22.13 | On Node 20.20.2, vitest crashed in `undici/lib/interceptor/decompress.js` and astryx printed "requires Node.js >=22.13.0" | `.nvmrc` pins 22.23.5. `ci.sh` stops at once on an older Node. `devEngines` in the JS client and React example make `npm ci` refuse it too. `engines` stays at 20.3, because the built client still runs there: the Node example passed on Node 20.20.2 |
| Missing usage instructions | The README's "run `npm run build` there" fails with `tsc: not found` on a fresh checkout | exit 127 | `clients/README.md` says `npm ci && npm run build`. New READMEs for the Node and Django examples |
| Dependency: undeclared package | The Django example's tests need pytest, which `requirements.txt` leaves out. CI never noticed, because it reused the Python client's venv | `No module named pytest` | `requirements.txt` adds pytest. CI now installs the example from that file in its own venv |
| Dependency: undeclared package | The OpenAPI check imports `openapi-spec-validator`, named only on the `ci.sh` command line | `No module named 'openapi_spec_validator'` | Added to the `test` extra |
| Code-level: wrong path assumption | `requirements.txt` holds `-e ../../clients/python`, which pip reads relative to where it runs, so it fails from the repository root | "is not a valid editable requirement" | The file and the example's README say to run pip from `examples/django_site` |
| Code-level: malformed config | `pyproject.toml` asked for `setuptools>=69`, but its SPDX `license = "MIT"` string needs newer. It only built because pip picks the newest setuptools | setuptools 69.0.0, 76.1.0 and 77.0.0 fail to build it. 77.0.1 and 77.0.3 build it | `setuptools>=77.0.3` |
| Unpublished closure | No Python lock. `openapi-spec-validator`, Django and pytest floated | | `clients/python/requirements-dev.lock` pins the 30 Python packages the client, its extras and the Django example install, plus pip and setuptools. CI applies it through `PIP_CONSTRAINT`, which also pins the isolated build of the package |
| Unpublished closure | `npx wrangler deploy` used whatever wrangler was newest | | Pinned to `wrangler@4.171.0` in the installer, the docs and `wrangler.toml.example`. `npx wrangler@4.171.0 deploy --dry-run` builds the Worker in the clean container |
| No pinned machine | No base image or toolchain pinned for a clean run | | `repro/Dockerfile` pins Ubuntu 22.04 by digest and checks Go 1.27.4 and Node 22.23.5 by SHA-256, for amd64 and arm64. `scripts/reproduce_clean_env.sh` and `provenance/` record each run |

Already in place before this change: `go.sum`, a `package-lock.json` in each npm folder, complete `go.mod` files, the relay's with a `go 1.27.0` line and a `toolchain go1.27.4` line, so an older Go downloads 1.27.4 rather than 1.27.0, and a gitleaks version pinned in `ci.sh`.

## Limits

- Ubuntu's apt packages (Python 3.10, git, curl) still move within 22.04's updates. Each run records the exact versions it got in `provenance/clean_env_run.json`.
- The Python lock is tested on Python 3.10.12 only. It is a constraints file, so another Python installs only the packages it needs, but those versions were not measured there.
- The Python lock pins versions, not file hashes. A hash lock would need the hash of every platform's wheel for packages such as `rpds-py` and `pydantic-core`, and this one was made on Linux x86-64 only.
- The arm64 Go and Node downloads are checked against their published SHA-256, but the arm64 image was not built.
- Deploying the Worker to Cloudflare was not run, only the dry run. wrangler's own dependencies resolve when `npx` installs it.
