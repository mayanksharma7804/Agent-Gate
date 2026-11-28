"""Minimal JSON-RPC 2.0 / MCP message handling.

AgentGate deliberately works on raw JSON rather than the MCP SDK's types, so that it can relay
messages from spec versions it does not fully model (unknown fields are preserved untouched).
All protocol knowledge lives in this module so a spec change has one place to land.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

JSONRPC = "2.0"
MAX_MESSAGE_BYTES = 16 * 1024 * 1024

# JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
# Implementation-defined server error range is -32000..-32099
AGENTGATE_DENIED = -32003


class Kind(StrEnum):
    REQUEST = "request"
    NOTIFICATION = "notification"
    RESPONSE = "response"
    ERROR = "error"


@dataclass
class Message:
    raw: dict[str, Any]
    kind: Kind

    @property
    def id(self) -> Any:
        return self.raw.get("id")

    @property
    def method(self) -> str | None:
        m = self.raw.get("method")
        return m if isinstance(m, str) else None

    @property
    def params(self) -> dict[str, Any]:
        p = self.raw.get("params")
        return p if isinstance(p, dict) else {}

    @property
    def result(self) -> dict[str, Any]:
        r = self.raw.get("result")
        return r if isinstance(r, dict) else {}

    def dumps(self) -> bytes:
        return dump(self.raw)


class ProtocolError(ValueError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def parse(line: bytes | str) -> Message:
    """Parse one newline-delimited JSON-RPC message. Raises ProtocolError if invalid."""
    if len(line) > MAX_MESSAGE_BYTES:
        raise ProtocolError(INVALID_REQUEST, "message too large")
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ProtocolError(PARSE_ERROR, f"invalid JSON: {e}") from e
    if isinstance(obj, list):
        # JSON-RPC batching was removed from MCP; refuse rather than inspect partially.
        raise ProtocolError(INVALID_REQUEST, "JSON-RPC batches are not supported")
    if not isinstance(obj, dict) or obj.get("jsonrpc") != JSONRPC:
        raise ProtocolError(INVALID_REQUEST, "not a JSON-RPC 2.0 object")
    if "method" in obj:
        if not isinstance(obj["method"], str):
            raise ProtocolError(INVALID_REQUEST, "method must be a string")
        return Message(obj, Kind.REQUEST if "id" in obj else Kind.NOTIFICATION)
    if "id" in obj and "error" in obj:
        return Message(obj, Kind.ERROR)
    if "id" in obj and "result" in obj:
        return Message(obj, Kind.RESPONSE)
    raise ProtocolError(INVALID_REQUEST, "unrecognised JSON-RPC message shape")


def dump(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def error_response(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC, "id": req_id, "error": err}


def iter_text(value: Any, _depth: int = 0) -> list[str]:
    """Collect every string inside a JSON value (keys excluded). Depth-limited."""
    if _depth > 32:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in iter_text(v, _depth + 1)]
    if isinstance(value, list):
        return [s for v in value for s in iter_text(v, _depth + 1)]
    return []


def iter_string_args(value: Any, path: str = "") -> list[tuple[str, str]]:
    """(dotted.path, string) pairs for every string inside tool-call arguments."""
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((path, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            out.extend(iter_string_args(v, f"{path}.{k}" if path else str(k)))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out.extend(iter_string_args(v, f"{path}[{i}]"))
    return out
