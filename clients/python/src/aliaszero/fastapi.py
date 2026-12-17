"""A ready contact endpoint for FastAPI (and plain Starlette routing).

    from fastapi import FastAPI
    from aliaszero.fastapi import contact_router

    app = FastAPI()
    app.include_router(contact_router(), prefix="/api")   # POST /api/contact

It takes JSON or a form and answers with the same JSON as the Django view and
the JavaScript handler. With no client given it reads ALIASZERO_ENDPOINT,
ALIASZERO_SECRET and ALIASZERO_SUPPORT_ADDRESS on the first post.

Needs `pip install "aliaszero[fastapi]"`. FastAPI is only imported when
contact_router is called, so the base package never needs it.
"""

# No "from __future__ import annotations" here: FastAPI reads the Request
# annotation of the route at run time, and Request is imported in the function.
from typing import Any

from . import handler
from .client import AliasZeroClient


def contact_router(client: AliasZeroClient | None = None, *, path: str = "/contact") -> Any:
    """An APIRouter with one POST route at path. Add your own rate limit and,
    for a public form, a captcha in front of it."""
    try:
        from fastapi import APIRouter, Request
        from fastapi.responses import JSONResponse
        from starlette.concurrency import run_in_threadpool
    except ImportError as e:  # pragma: no cover - depends on the install
        raise ImportError('aliaszero.fastapi needs FastAPI: pip install "aliaszero[fastapi]"') from e

    get_client = handler.client_getter(client)
    router = APIRouter()

    async def read_body(request: Request) -> bytes | None:
        """The body, or None when it grows past the limit. A chunked post has no
        Content-Length, so the size is counted while reading as well."""
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > handler.MAX_BODY:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    async def read_form(request: Request, body: bytes) -> dict[str, Any] | None:
        # Starlette parses multipart from a request whose body is already read.
        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": body, "more_body": False}

        try:
            form = await Request(request.scope, receive).form()
        except Exception:
            return None
        try:
            return {k: v for k, v in form.items() if isinstance(v, str)}
        finally:
            await form.close()

    @router.post(path, include_in_schema=True, summary="Send a contact form through AliasZero")
    async def contact(request: Request) -> JSONResponse:
        def answer(a: handler.Answer) -> JSONResponse:
            return JSONResponse(a[1], status_code=a[0])

        bad = handler.check_length(request.headers.get("content-length"))
        if bad:
            return answer(bad)
        ctype = handler.media_type(request.headers.get("content-type"))
        if ctype not in (handler.JSON, handler.URLENCODED, handler.MULTIPART):
            return answer(handler.unsupported())
        body = await read_body(request)
        if body is None:
            return answer((413, handler.too_large()))
        if ctype == handler.JSON:
            data = handler.parse_json(body)
        elif ctype == handler.URLENCODED:
            data = handler.parse_urlencoded(body)
        else:
            data = await read_form(request, body)
        if data is None:
            return answer(handler.unreadable())
        # The client is synchronous, so it runs in a worker thread.
        return answer(await run_in_threadpool(handler.submit, get_client, data))

    return router
