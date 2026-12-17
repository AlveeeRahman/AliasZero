"""A JSON contact endpoint with the same request and response shape as the
JavaScript handler, so the React example can post to Django unchanged.

CSRF protection stays on. A page served by Django sends the csrftoken cookie
value in the X-CSRFToken header, as the Django docs describe for AJAX.
"""

from __future__ import annotations

import json
import logging

from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from aliaszero import AliasZeroError, AliasZeroRejected, AliasZeroValidationError
from aliaszero.handler import REFUSED

from . import get_client

log = logging.getLogger("aliaszero")
MAX_BODY = 64 * 1024


@require_POST
def contact(request: HttpRequest) -> JsonResponse:
    try:
        length = int(request.META.get("CONTENT_LENGTH") or 0)
    except ValueError:
        return JsonResponse({"ok": False, "error": "bad request"}, status=400)
    if length > MAX_BODY:
        return JsonResponse({"ok": False, "error": "request too large"}, status=413)
    ctype = request.content_type or ""
    if ctype == "application/json":
        try:
            data = json.loads(request.body or b"{}")
        except ValueError:
            return JsonResponse({"ok": False, "error": "could not read the form"}, status=400)
        if not isinstance(data, dict):
            return JsonResponse({"ok": False, "error": "could not read the form"}, status=400)
    elif ctype in ("application/x-www-form-urlencoded", "multipart/form-data"):
        data = request.POST.dict()
    else:
        return JsonResponse({"ok": False, "error": "send JSON or a form"}, status=415)

    try:
        result = get_client().submit_contact(data)
    except AliasZeroValidationError as e:
        return JsonResponse({"ok": False, "errors": e.errors}, status=400)
    except AliasZeroRejected as e:
        log.warning("aliaszero contact refused: %r", str(e))
        return JsonResponse({"ok": False, "error": REFUSED}, status=422)
    except AliasZeroError as e:
        # Auth and network problems are ours, not the visitor's.
        log.warning("aliaszero contact failed: %s", type(e).__name__)
        return JsonResponse({"ok": False, "error": "Your message could not be sent right now. Please try again later."}, status=502)
    except Exception as e:
        # Anything unexpected still gets a plain answer, never Django's debug
        # page, whose frame locals would include the signing secret.
        log.error("aliaszero contact error: %s", type(e).__name__)
        return JsonResponse({"ok": False, "error": "Your message could not be sent right now. Please try again later."}, status=500)
    return JsonResponse({"ok": True, "status": result["status"]})
