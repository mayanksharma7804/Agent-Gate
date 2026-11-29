"""Extra audit sinks. Splunk HTTP Event Collector (HEC) for now.

Events are queued and sent in batches from a background thread, so a slow or unreachable SIEM
never adds latency to tool calls. If the queue fills up, events are dropped and counted; the
local JSONL file stays the source of truth. Standard library only (no extra dependency).

The HEC token comes from the environment (AGENTGATE_HEC_TOKEN), never from the policy file.
"""

from __future__ import annotations

import json
import os
import queue
import ssl
import threading
import time
import urllib.request
from datetime import datetime
from typing import Any, Protocol


class Sink(Protocol):
    def send(self, record: dict[str, Any]) -> None: ...
    def close(self) -> None: ...


class HecSink:
    def __init__(
        self,
        url: str,
        token: str,
        *,
        verify_tls: bool = True,
        sourcetype: str = "agentgate:audit",
        index: str | None = None,
        batch_size: int = 50,
        flush_interval_s: float = 1.0,
        max_queue: int = 10_000,
        timeout_s: float = 5.0,
    ) -> None:
        if not url.startswith(("https://", "http://")):
            raise ValueError("HEC URL must start with http:// or https://")
        self.url = url.rstrip("/")
        if not self.url.endswith("/services/collector/event"):
            self.url += "/services/collector/event"
        self._token = token
        self.sourcetype, self.index = sourcetype, index
        self.batch_size, self.flush_interval_s, self.timeout_s = (
            batch_size,
            flush_interval_s,
            timeout_s,
        )
        self._ctx = ssl.create_default_context()
        if not verify_tls:  # only for a local lab Splunk with a self-signed certificate
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        self._q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=max_queue)
        self.sent = self.dropped = self.failed = 0
        self._thread = threading.Thread(target=self._run, name="agentgate-hec", daemon=True)
        self._thread.start()

    @classmethod
    def from_env(cls) -> HecSink | None:
        url, token = os.environ.get("AGENTGATE_HEC_URL"), os.environ.get("AGENTGATE_HEC_TOKEN")
        if not url or not token:
            return None
        return cls(
            url,
            token,
            verify_tls=os.environ.get("AGENTGATE_HEC_INSECURE") != "1",
            index=os.environ.get("AGENTGATE_HEC_INDEX") or None,
        )

    def send(self, record: dict[str, Any]) -> None:
        try:
            self._q.put_nowait(record)
        except queue.Full:
            self.dropped += 1

    def close(self, timeout_s: float = 5.0) -> None:
        self._q.put(None)
        self._thread.join(timeout_s)

    def _envelope(self, rec: dict[str, Any]) -> dict[str, Any]:
        env: dict[str, Any] = {
            "event": rec,
            "sourcetype": self.sourcetype,
            "source": "agentgate",
            "host": rec.get("server", "agentgate"),
        }
        try:
            env["time"] = datetime.fromisoformat(rec["ts"].replace("Z", "+00:00")).timestamp()
        except (KeyError, ValueError, AttributeError):
            env["time"] = time.time()
        if self.index:
            env["index"] = self.index
        return env

    def _post(self, batch: list[dict[str, Any]]) -> None:
        body = "".join(json.dumps(self._envelope(r), default=str) for r in batch).encode()
        req = urllib.request.Request(  # noqa: S310 - scheme validated in __init__
            self.url,
            data=body,
            method="POST",
            headers={"Authorization": f"Splunk {self._token}", "Content-Type": "application/json"},
        )
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_s, context=self._ctx) as r:  # noqa: S310 - URL scheme validated in __init__
                    if 200 <= r.status < 300:
                        self.sent += len(batch)
                        return
            except OSError:
                time.sleep(0.2 * 2**attempt)
        self.failed += len(batch)

    def _run(self) -> None:
        batch: list[dict[str, Any]] = []
        deadline = time.monotonic() + self.flush_interval_s
        while True:
            try:
                item = self._q.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                item = ...  # type: ignore[assignment]
            if item is None:
                if batch:
                    self._post(batch)
                return
            if isinstance(item, dict):
                batch.append(item)
            if batch and (len(batch) >= self.batch_size or time.monotonic() >= deadline):
                self._post(batch)
                batch = []
            if time.monotonic() >= deadline:
                deadline = time.monotonic() + self.flush_interval_s
