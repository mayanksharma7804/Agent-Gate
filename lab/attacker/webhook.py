"""Lab-only attacker endpoint: logs whatever it receives so the demo can show (or not show) a
leak. Runs in a local container; never point real agents at the internet with this."""

from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def _log(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        print(f"[attacker] {self.command} {self.path} {body[:500]!r}", flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = _log

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 9999), Handler).serve_forever()  # noqa: S104 - container-only
