import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agentgate.approvals import DenyApprover, TelegramApprover, make_approver


@pytest.fixture
def fake_telegram():
    state = {"sent": [], "answer": "allow", "chat": "42"}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = self.path.rsplit("/", 1)[-1]
            result = []
            if method == "sendMessage":
                state["sent"].append(body)
                result = {"message_id": 1}
            elif method == "getUpdates" and state["sent"]:
                nonce = state["sent"][-1]["reply_markup"]["inline_keyboard"][0][0][
                    "callback_data"
                ].split(":")[1]
                result = [
                    {
                        "update_id": 7,
                        "callback_query": {
                            "id": "cq1",
                            "data": f"{state['answer']}:{nonce}",
                            "message": {"chat": {"id": int(state["chat"])}},
                        },
                    }
                ]
            out = json.dumps({"ok": True, "result": result}).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", state
    srv.shutdown()


async def test_telegram_allow_and_deny(fake_telegram):
    base, state = fake_telegram
    tg = TelegramApprover("TOKEN", "42", timeout_s=5, api_base=base)
    assert await tg.ask("shell/run_command wants to run") is True
    assert "AgentGate approval needed" in state["sent"][0]["text"]
    state["answer"] = "deny"
    assert await tg.ask("again") is False


async def test_telegram_ignores_other_chats_and_times_out(fake_telegram):
    base, state = fake_telegram
    state["chat"] = "999"  # someone else pressing the button
    tg = TelegramApprover("TOKEN", "42", timeout_s=2, api_base=base)
    assert await tg.ask("x") is False


def test_make_approver_telegram_needs_env(monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    assert isinstance(make_approver("telegram"), DenyApprover)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "1")
    assert isinstance(make_approver("telegram"), TelegramApprover)


async def test_tty_approver_allow_deny_and_timeout(monkeypatch):
    import time

    from agentgate.approvals import TtyApprover

    tty = TtyApprover(timeout_s=0.5)
    monkeypatch.setattr(TtyApprover, "_prompt", staticmethod(lambda p: True))
    assert await tty.ask("run?") is True
    monkeypatch.setattr(TtyApprover, "_prompt", staticmethod(lambda p: False))
    assert await tty.ask("run?") is False

    def no_tty(p):
        raise OSError("no terminal")

    monkeypatch.setattr(TtyApprover, "_prompt", staticmethod(no_tty))
    assert await tty.ask("run?") is False  # no terminal -> fail closed

    monkeypatch.setattr(TtyApprover, "_prompt", staticmethod(lambda p: time.sleep(2) or True))
    assert await tty.ask("run?") is False  # nobody answers -> fail closed


async def test_deny_approver():
    assert await DenyApprover().ask("x") is False
