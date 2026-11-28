"""stdio relay: AgentGate sits between the MCP client (our stdin/stdout) and the real server
(a subprocess), relaying newline-delimited JSON-RPC both ways through the pipeline.

Our stdin is read on a thread rather than with asyncio pipes so that it works the same way on
Windows (ProactorEventLoop) and POSIX. The server's stderr is inherited, so its logs still show
up wherever the client puts them.
"""

from __future__ import annotations

import asyncio
import contextlib
import shutil
import sys
import threading
from typing import BinaryIO

from agentgate.pipeline import Pipeline
from agentgate.protocol.models import MAX_MESSAGE_BYTES


class _Writer:
    """Serialises writes from both relay directions onto one binary stream."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.lock = asyncio.Lock()

    async def write(self, data: bytes) -> None:
        async with self.lock:
            self.stream.write(data)
            self.stream.flush()


def _start_reader(stream: BinaryIO) -> asyncio.Queue[bytes]:
    """Read lines on a daemon thread (a blocked readline must never keep the process alive)."""
    loop = asyncio.get_running_loop()
    q: asyncio.Queue[bytes] = asyncio.Queue()

    def run() -> None:
        try:
            for line in iter(stream.readline, b""):
                loop.call_soon_threadsafe(q.put_nowait, line)
        except (OSError, ValueError):
            pass
        finally:
            with contextlib.suppress(RuntimeError):  # loop may already be closed
                loop.call_soon_threadsafe(q.put_nowait, b"")  # EOF marker

    threading.Thread(target=run, name="agentgate-stdin", daemon=True).start()
    return q


async def run_stdio_proxy(
    command: list[str],
    pipeline: Pipeline,
    *,
    client_in: BinaryIO | None = None,
    client_out: BinaryIO | None = None,
) -> int:
    client_in = client_in or sys.stdin.buffer
    client_out_w = _Writer(client_out or sys.stdout.buffer)
    exe = shutil.which(command[0]) or command[0]  # resolves npx.cmd etc. on Windows
    proc = await asyncio.create_subprocess_exec(
        exe,
        *command[1:],
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,
        limit=MAX_MESSAGE_BYTES + 1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    server_in, server_out = proc.stdin, proc.stdout
    server_lock = asyncio.Lock()
    pipeline.audit.emit("session_start", command=command, pid=proc.pid)

    async def to_server(data: bytes) -> None:
        async with server_lock:
            server_in.write(data)
            await server_in.drain()

    client_lines = _start_reader(client_in)

    async def client_to_server() -> None:
        while True:
            line = await client_lines.get()
            if not line:
                break  # client closed stdin
            if not line.strip():
                continue
            out = await pipeline.from_client(line)
            if out.forward is not None:
                try:
                    await to_server(out.forward)
                except (BrokenPipeError, ConnectionResetError):
                    break
            if out.reply is not None:
                await client_out_w.write(out.reply)
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            server_in.close()

    async def server_to_client() -> None:
        while True:
            try:
                line = await server_out.readline()
            except ValueError:  # line longer than the limit
                pipeline.audit.emit(
                    "protocol_error",
                    direction="server->client",
                    error="message too large",
                    decision="drop",
                )
                continue
            if not line:
                break  # server exited
            if not line.strip():
                continue
            out = await pipeline.from_server(line)
            if out.forward is not None:
                await client_out_w.write(out.forward)
            if out.reply is not None:
                await to_server(out.reply)

    c2s = asyncio.create_task(client_to_server())
    s2c = asyncio.create_task(server_to_client())
    # The session ends when the server's stdout closes (it exited or closed it after we
    # closed its stdin). If the client goes away first, give the server a moment to exit.
    done, _ = await asyncio.wait({c2s, s2c}, return_when=asyncio.FIRST_COMPLETED)
    if c2s in done and not s2c.done():
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(asyncio.shield(s2c), timeout=5)
    for t in (c2s, s2c):
        if not t.done():
            t.cancel()
    try:
        code = await asyncio.wait_for(proc.wait(), timeout=5)
    except TimeoutError:
        proc.terminate()
        try:
            code = await asyncio.wait_for(proc.wait(), timeout=3)
        except TimeoutError:
            proc.kill()
            code = await proc.wait()
    pipeline.audit.emit("session_end", exit_code=code)
    return code
