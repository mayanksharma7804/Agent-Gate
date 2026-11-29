"""Streamable HTTP reverse proxy (ASGI, Starlette + httpx).

    MCP client --HTTP--> agentgate serve --HTTP--> upstream MCP server

Every JSON-RPC message in a POST body, a JSON response or an SSE event goes through the same
Pipeline as the stdio relay. One Pipeline per `Mcp-Session-Id`, so request ids from different
sessions never collide. Hop-by-hop headers are dropped; everything else (Authorization,
Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID) passes through unchanged.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from agentgate.pipeline import Pipeline
from agentgate.protocol import models as p

SESSION_HEADER = "mcp-session-id"
_HOP_BY_HOP = {
    "host",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "content-encoding",
    "accept-encoding",
}
_NO_SESSION = "-"


def _request_id(body: bytes) -> Any:
    try:
        obj = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    return obj.get("id") if isinstance(obj, dict) else None


def _forward_headers(headers: Any) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _HOP_BY_HOP}


async def sse_events(chunks: AsyncIterator[str]) -> AsyncIterator[list[str]]:
    """Group an SSE text stream into events (lists of raw lines, without the blank separator)."""
    buf = ""
    event: list[str] = []
    async for chunk in chunks:
        buf += chunk
        while True:
            nl = buf.find("\n")
            if nl < 0:
                break
            line, buf = buf[:nl].rstrip("\r"), buf[nl + 1 :]
            if line == "":
                if event:
                    yield event
                event = []
            else:
                event.append(line)
    if event:
        yield event


class HttpGateway:
    def __init__(
        self,
        upstream: str,
        make_pipeline: Callable[[str], Pipeline],
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.upstream = upstream.rstrip("/")
        self.make_pipeline = make_pipeline
        self.client = client or httpx.AsyncClient(timeout=httpx.Timeout(30.0, read=None))
        self.pipelines: dict[str, Pipeline] = {}
        self.app = Starlette(
            routes=[
                Route("/{path:path}", self.handle, methods=["GET", "POST", "DELETE"]),
            ]
        )

    def pipeline_for(self, session: str | None) -> Pipeline:
        key = session or _NO_SESSION
        if key not in self.pipelines:
            self.pipelines[key] = self.make_pipeline(key)
        return self.pipelines[key]

    def _url(self, request: Request) -> str:
        path = request.path_params.get("path", "")
        url = f"{self.upstream}/{path}" if path else self.upstream
        return url + (f"?{request.url.query}" if request.url.query else "")

    async def handle(self, request: Request) -> Response:
        session = request.headers.get(SESSION_HEADER)
        pipe = self.pipeline_for(session)
        body = b""
        if request.method == "POST":
            body = await request.body()
            out = await pipe.from_client(body.strip() + b"\n")
            if out.reply is not None:  # denied: answer the client ourselves
                return Response(out.reply.strip(), status_code=200, media_type="application/json")
            body = out.forward or b""

        upstream_req = self.client.build_request(
            request.method,
            self._url(request),
            headers=_forward_headers(request.headers),
            content=body or None,
        )
        try:
            resp = await self.client.send(upstream_req, stream=True)
        except httpx.HTTPError as e:
            pipe.audit.emit("upstream_error", error=f"{type(e).__name__}: {e}")
            return JSONResponse(
                p.error_response(_request_id(body), -32000, "AgentGate: upstream unreachable"),
                status_code=502,
            )

        new_session = resp.headers.get(SESSION_HEADER)
        if new_session and not session and _NO_SESSION in self.pipelines:
            # Bind the pipeline that saw `initialize` to the session the server just assigned.
            self.pipelines[new_session] = self.pipelines.pop(_NO_SESSION)
            pipe = self.pipelines[new_session]
        if request.method == "DELETE" and session:
            self.pipelines.pop(session, None)

        headers = _forward_headers(resp.headers)
        ctype = resp.headers.get("content-type", "")
        if ctype.startswith("text/event-stream"):
            return StreamingResponse(
                self._filter_sse(resp, pipe),
                status_code=resp.status_code,
                headers=headers,
                background=BackgroundTask(resp.aclose),
            )
        raw = await resp.aread()
        await resp.aclose()
        if ctype.startswith("application/json") and raw.strip():
            out = await pipe.from_server(raw.strip() + b"\n")
            if out.forward is None:
                return JSONResponse(
                    p.error_response(None, -32000, "AgentGate: dropped invalid upstream message"),
                    status_code=502,
                )
            raw = out.forward.strip()
        return Response(raw, status_code=resp.status_code, headers=headers)

    async def _filter_sse(self, resp: httpx.Response, pipe: Pipeline) -> AsyncIterator[bytes]:
        async for event in sse_events(resp.aiter_text()):
            data_lines = [ln[5:].removeprefix(" ") for ln in event if ln.startswith("data:")]
            other = [ln for ln in event if not ln.startswith("data:")]
            if not data_lines:
                yield ("\n".join(event) + "\n\n").encode()
                continue
            data = "\n".join(data_lines)
            try:
                json.loads(data)
            except json.JSONDecodeError:
                pipe.audit.emit(
                    "protocol_error",
                    direction="server->client",
                    error="non-JSON SSE data",
                    decision="drop",
                )
                continue
            out = await pipe.from_server(data.encode() + b"\n")
            if out.forward is None:
                continue
            lines = [*other, "data: " + out.forward.decode().strip()]
            yield ("\n".join(lines) + "\n\n").encode()

    async def aclose(self) -> None:
        await self.client.aclose()
