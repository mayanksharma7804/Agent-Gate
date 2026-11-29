"""Structured audit events (JSON lines, loosely aligned with OCSF). One event per decision."""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from agentgate.findings import Finding, Severity

_SEV_ORDER = [s.value for s in Severity]


class AuditLog:
    """Thread-safe JSONL writer. sink: a file path, or "stderr"."""

    def __init__(
        self,
        sink: str | Path,
        *,
        session: str,
        server: str,
        client: str = "unknown",
        extra_sinks: list[Any] | None = None,
    ):
        self.session, self.server, self.client = session, server, client
        self.extra_sinks = extra_sinks or []
        self._lock = threading.Lock()
        self._fh: TextIO
        if str(sink) == "stderr":
            self._fh, self._owned = sys.stderr, False
        else:
            p = Path(sink)
            p.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            self._fh, self._owned = os.fdopen(fd, "a", encoding="utf-8"), True

    def emit(
        self,
        event: str,
        *,
        method: str | None = None,
        tool: str | None = None,
        decision: str | None = None,
        rule: str | None = None,
        findings: list[Finding] | None = None,
        latency_ms: float | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "event": event,
            "session": self.session,
            "client": self.client,
            "server": self.server,
        }
        for k, v in (("method", method), ("tool", tool), ("decision", decision), ("rule", rule)):
            if v is not None:
                rec[k] = v
        if findings:
            rec["findings"] = [f.to_dict() for f in findings]
            # Flattened fields: SIEM rules match on these instead of nested arrays.
            rec["finding_ids"] = sorted({f.id for f in findings})
            rec["owasp"] = sorted({f.owasp for f in findings if f.owasp})
            rec["severity"] = max((f.severity.value for f in findings), key=_SEV_ORDER.index)
        if latency_ms is not None:
            rec["latency_ms"] = round(latency_ms, 3)
        rec.update({k: v for k, v in extra.items() if v is not None})
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
        for sink in self.extra_sinks:
            sink.send(rec)
        return rec

    def close(self) -> None:
        if self._owned:
            self._fh.close()
