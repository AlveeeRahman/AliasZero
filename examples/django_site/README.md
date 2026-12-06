# Django example

A small Django site with the AliasZero contact form, using `aliaszero.django` from [`clients/python`](../../clients/python).

Needs Python 3.10 or newer. Run every command from this folder, because the `-e` path in `requirements.txt` is relative to where pip runs.

```
cd examples/django_site
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python manage.py check
.venv/bin/python -m pytest -q
```

`requirements.txt` installs the client with its Django extra and pytest, pinned by `clients/python/requirements-dev.lock`.

The end to end tests skip unless `ALIASZERO_DEV_URL` points at a running dev server. From the repository root:

```
go run ./cmd/aliaszero-devserver -listen 127.0.0.1:8199 -secret aliaszero-dev-secret-do-not-use-in-production &
cd examples/django_site && ALIASZERO_DEV_URL=http://127.0.0.1:8199 .venv/bin/python -m pytest -q
```

To run the site, set `ALIASZERO_ENDPOINT`, `ALIASZERO_SECRET` and `ALIASZERO_SUPPORT_ADDRESS`, then `.venv/bin/python manage.py runserver`.
