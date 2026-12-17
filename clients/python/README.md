# aliaszero (Python)

Sign and send mail to the AliasZero relay from Python, with ready contact handlers for Django, FastAPI and Flask. The base package uses the standard library only. Each framework is an optional extra.

```python
from aliaszero import AliasZeroClient

client = AliasZeroClient(
    "http://127.0.0.1:8090/inbound",
    os.environ["ALIASZERO_SECRET"],
    support_address="support@example.com",
)
client.submit_contact({"name": "Jane", "email": "jane@example.com", "message": "Hello"})
```

See the repository's clients/README.md for Django setup.

## Ready contact handlers

All three take JSON or a form post and give the same answers, so one page can post to any of them.

| Case | Status | Body |
| --- | --- | --- |
| Sent | 200 | `{"ok": true, "status": "forwarded"}` |
| Honeypot field `website` filled | 200 | `{"ok": true, "status": "ignored"}` and nothing is sent |
| Bad fields | 400 | `{"ok": false, "errors": {"email": "..."}}` |
| Body that isn't a JSON object, or a bad Content-Length | 400 | `{"ok": false, "error": "..."}` |
| Not JSON, urlencoded or multipart | 415 | `{"ok": false, "error": "send JSON or a form"}` |
| Body over 64 KiB | 413 | `{"ok": false, "error": "request too large"}` |
| AliasZero refused the mail | 422 | `{"ok": false, "error": "Your message was refused and was not sent. Please contact us another way."}`, and the relay's reason goes to the `aliaszero` logger |
| Signature or network problem | 502 | a plain "could not be sent right now" message |
| Missing settings or any other fault | 500 | the same plain message |

No answer ever holds the secret, a stack trace or a server detail. Problems on your side go to the `aliaszero` logger by error type only. A refusal also logs the relay's reason there, because it can name a mail server and must not reach the visitor.

The FastAPI and Flask handlers read their settings from the environment on the first post: `ALIASZERO_ENDPOINT`, `ALIASZERO_SECRET` and `ALIASZERO_SUPPORT_ADDRESS`, plus `ALIASZERO_TIMEOUT` in seconds if you want one. You can pass your own `AliasZeroClient` instead.

### FastAPI

```sh
pip install "./clients/python[fastapi]"
```

```python
from fastapi import FastAPI
from aliaszero.fastapi import contact_router

app = FastAPI()
app.include_router(contact_router(), prefix="/api")  # POST /api/contact
```

Run it with `uvicorn main:app`. The client is synchronous, so the handler runs it in a worker thread.

### Flask

```sh
pip install "./clients/python[flask]"
```

```python
from flask import Flask
from aliaszero.flask import contact_blueprint

app = Flask(__name__)
app.register_blueprint(contact_blueprint(), url_prefix="/api")  # POST /api/contact
```

Run it with `flask --app main run`. It needs Flask 3.1 or newer for the size limit on each request.

### Django

Add `"aliaszero.django"` to `INSTALLED_APPS`, set `ALIASZERO` in settings and include `aliaszero.django.urls`. CSRF stays on. See clients/README.md.

### Before you go live

Anyone can type anyone's address into a public form. Put a rate limit and a captcha in front of the route. Flask-Limiter and slowapi are common choices for Flask and FastAPI. The handlers keep the honeypot and the size limit themselves. Keep the secret on the server. It never goes into a page or a front-end bundle.

## Tests

```sh
python3 -m venv .venv
.venv/bin/pip install -c clients/python/requirements-dev.lock -e "clients/python[django,fastapi,flask,test]"
cd clients/python && ../../.venv/bin/python -m pytest -q
```

Set `ALIASZERO_DEV_URL` to a running `cmd/aliaszero-devserver` to run the end to end tests too. Without FastAPI or Flask installed, their tests are skipped.
