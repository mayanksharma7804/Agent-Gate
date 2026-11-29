"""Resolving `ask` decisions. stdio is owned by the MCP protocol, so a human can only be asked
out-of-band: on the controlling terminal (tty mode) or, later, a local web page / chat bot."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import time
import urllib.request
from typing import Any, Protocol


class Approver(Protocol):
    async def ask(self, prompt: str) -> bool: ...


class DenyApprover:
    """No human available: `ask` fails closed."""

    async def ask(self, prompt: str) -> bool:
        return False


class TtyApprover:
    """Prompt on the controlling terminal. Only works when the client was started from one."""

    def __init__(self, timeout_s: float = 60.0) -> None:
        self.timeout_s = timeout_s
        self._lock = asyncio.Lock()

    async def ask(self, prompt: str) -> bool:
        async with self._lock:  # one prompt at a time
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(self._prompt, prompt), self.timeout_s
                )
            except (TimeoutError, OSError):
                return False

    @staticmethod
    def _prompt(prompt: str) -> bool:
        dev = "CON" if os.name == "nt" else "/dev/tty"
        with open(dev, "r+", encoding="utf-8") as tty:
            tty.write(f"\n[AgentGate] {prompt}\nAllow? [y/N] ")
            tty.flush()
            return tty.readline().strip().lower() in {"y", "yes"}


class TelegramApprover:
    """Ask on Telegram: sends the request with Allow/Deny buttons and waits for a tap.

    Configure with TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID (create a bot with @BotFather and
    send it one message first). No reply within the timeout means deny (fail closed).
    """

    def __init__(
        self,
        token: str,
        chat_id: str,
        timeout_s: float = 120.0,
        api_base: str = "https://api.telegram.org",
    ) -> None:
        self.token, self.chat_id, self.timeout_s = token, chat_id, timeout_s
        self.api = f"{api_base.rstrip('/')}/bot{token}"
        self._lock = asyncio.Lock()
        self._offset = 0

    @classmethod
    def from_env(cls) -> TelegramApprover | None:
        token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
        return cls(token, chat) if token and chat else None

    def _call(self, method: str, payload: dict[str, object], timeout: float = 30.0) -> Any:
        req = urllib.request.Request(  # noqa: S310 - fixed https API (or a test base URL)
            f"{self.api}/{method}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            return json.load(r)

    def _ask_blocking(self, prompt: str) -> bool:
        nonce = secrets.token_hex(6)
        text = f"AgentGate approval needed\n\n{prompt[:3500]}"
        self._call(
            "sendMessage",
            {
                "chat_id": self.chat_id,
                "text": text,
                "reply_markup": {
                    "inline_keyboard": [
                        [
                            {"text": "Allow", "callback_data": f"allow:{nonce}"},
                            {"text": "Deny", "callback_data": f"deny:{nonce}"},
                        ]
                    ]
                },
            },
        )
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            wait = int(min(20, max(1, deadline - time.monotonic())))
            updates = self._call(
                "getUpdates",
                {"offset": self._offset, "timeout": wait, "allowed_updates": ["callback_query"]},
                timeout=wait + 10,
            ).get("result", [])
            for u in updates:
                self._offset = max(self._offset, int(u["update_id"]) + 1)
                cq = u.get("callback_query") or {}
                data = str(cq.get("data", ""))
                chat = str(((cq.get("message") or {}).get("chat") or {}).get("id", ""))
                if data.endswith(f":{nonce}") and chat == str(self.chat_id):
                    self._call("answerCallbackQuery", {"callback_query_id": cq.get("id")})
                    return data.startswith("allow:")
        return False

    async def ask(self, prompt: str) -> bool:
        async with self._lock:  # one pending approval at a time
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(self._ask_blocking, prompt), self.timeout_s + 30
                )
            except (TimeoutError, OSError, ValueError, KeyError):
                return False


def make_approver(mode: str) -> Approver:
    if mode == "tty":
        return TtyApprover()
    if mode == "telegram":
        tg = TelegramApprover.from_env()
        if tg is not None:
            return tg
    return DenyApprover()
