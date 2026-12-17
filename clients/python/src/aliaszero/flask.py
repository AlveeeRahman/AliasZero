"""A ready contact endpoint for Flask.

    from flask import Flask
    from aliaszero.flask import contact_blueprint

    app = Flask(__name__)
    app.register_blueprint(contact_blueprint(), url_prefix="/api")   # POST /api/contact

It takes JSON or a form and answers with the same JSON as the Django view and
the JavaScript handler. With no client given it reads ALIASZERO_ENDPOINT,
ALIASZERO_SECRET and ALIASZERO_SUPPORT_ADDRESS on the first post.

Needs `pip install "aliaszero[flask]"` (Flask 3.1 or newer, for the per request
size limit). Flask is only imported when contact_blueprint is called, so the
base package never needs it.
"""

from __future__ import annotations

from typing import Any

from . import handler
from .client import AliasZeroClient


def contact_blueprint(client: AliasZeroClient | None = None, *, path: str = "/contact", name: str = "aliaszero") -> Any:
    """A Blueprint with one POST route at path. Add your own rate limit and,
    for a public form, a captcha in front of it."""
    try:
        from flask import Blueprint, jsonify, request
        from werkzeug.exceptions import RequestEntityTooLarge
    except ImportError as e:  # pragma: no cover - depends on the install
        raise ImportError('aliaszero.flask needs Flask: pip install "aliaszero[flask]"') from e

    get_client = handler.client_getter(client)
    bp = Blueprint(name, __name__)

    @bp.post(path)
    def contact() -> Any:
        def answer(a: handler.Answer) -> Any:
            return jsonify(a[1]), a[0]

        bad = handler.check_length(request.headers.get("Content-Length"))
        if bad:
            return answer(bad)
        ctype = handler.media_type(request.headers.get("Content-Type"))
        if ctype not in (handler.JSON, handler.URLENCODED, handler.MULTIPART):
            return answer(handler.unsupported())
        # A chunked post has no Content-Length. Werkzeug stops reading one byte
        # past the limit, and a body that long is refused here.
        request.max_content_length = handler.MAX_BODY + 1
        try:
            body = request.get_data(cache=True)
            if len(body) > handler.MAX_BODY:
                return answer((413, handler.too_large()))
            if ctype == handler.JSON:
                data = handler.parse_json(body)
            else:
                # Parsed from the cached body. A repeated name keeps its last
                # value, as Django's QueryDict.dict() does.
                data = {k: v[-1] for k, v in request.form.lists()}
        except RequestEntityTooLarge:
            return answer((413, handler.too_large()))
        if data is None:
            return answer(handler.unreadable())
        return answer(handler.submit(get_client, data))

    return bp
