import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agentgate.audit import AuditLog
from agentgate.findings import Finding, Severity
from agentgate.sinks import HecSink


@pytest.fixture
def hec_server():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            received.append((self.path, self.headers["Authorization"], body))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"text":"Success","code":0}')

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", received
    srv.shutdown()


def parse_hec(body):
    dec, out, i = json.JSONDecoder(), [], 0
    while i < len(body):
        obj, i = dec.raw_decode(body, i)
        out.append(obj)
    return out


def test_hec_batches_and_flattened_fields(tmp_path, hec_server):
    url, received = hec_server
    sink = HecSink(url, "test-token", flush_interval_s=0.1)
    log = AuditLog(tmp_path / "a.jsonl", session="s1", server="weather", extra_sinks=[sink])
    f = Finding("AG-TAINT-001", "taint", Severity.HIGH, 0.9, "flow", owasp="MCP10")
    log.emit("tool_call", tool="get_forecast", decision="deny", rule=f.id, findings=[f])
    log.emit("session_end")
    sink.close()

    assert received and all(p == "/services/collector/event" for p, _, _ in received)
    assert received[0][1] == "Splunk test-token"
    events = [e for _, _, body in received for e in parse_hec(body)]
    assert [e["event"]["event"] for e in events] == ["tool_call", "session_end"]
    first = events[0]
    assert first["sourcetype"] == "agentgate:audit" and isinstance(first["time"], float)
    assert first["event"]["finding_ids"] == ["AG-TAINT-001"]
    assert first["event"]["owasp"] == ["MCP10"] and first["event"]["severity"] == "high"


def test_unreachable_hec_never_blocks(tmp_path):
    sink = HecSink("http://127.0.0.1:9", "t", flush_interval_s=0.05, timeout_s=0.2)
    log = AuditLog(tmp_path / "a.jsonl", session="s", server="x", extra_sinks=[sink])
    log.emit("tool_call", decision="allow")  # must return immediately
    sink.close(timeout_s=5)
    assert sink.failed == 1 and sink.sent == 0


def test_from_env(monkeypatch):
    monkeypatch.delenv("AGENTGATE_HEC_URL", raising=False)
    assert HecSink.from_env() is None
    monkeypatch.setenv("AGENTGATE_HEC_URL", "https://splunk:8088")
    monkeypatch.setenv("AGENTGATE_HEC_TOKEN", "x")
    s = HecSink.from_env()
    assert s is not None and s.url == "https://splunk:8088/services/collector/event"
    s.close()


def test_rejects_non_http_url():
    with pytest.raises(ValueError):
        HecSink("file:///etc/passwd", "t")
