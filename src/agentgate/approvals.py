"""Resolving `ask` decisions. stdio is owned by the MCP protocol, so a human can only be asked
out-of-band: on the controlling terminal (tty mode) or, later, a local web page / chat bot."""

from __future__ import annotations

import asyncio
import os
from typing import Protocol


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


def make_approver(mode: str) -> Approver:
    if mode == "tty":
        return TtyApprover()
    return DenyApprover()
