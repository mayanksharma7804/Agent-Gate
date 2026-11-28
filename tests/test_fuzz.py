"""Fuzzing (plan §9): the proxy must never crash, and must never forward what it can't parse."""

import asyncio
import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from agentgate.audit import AuditLog
from agentgate.detectors.manifest_guard import PinStore
from agentgate.detectors.taint import TaintStore
from agentgate.pipeline import Pipeline
from agentgate.policy import load_policy

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=40),
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=10), inner, max_size=4)
    ),
    max_leaves=20,
)
messages = st.fixed_dictionaries(
    {
        "jsonrpc": st.sampled_from(["2.0", "1.0", 2]),
        "method": st.sampled_from(["tools/call", "tools/list", "resources/read", "ping", "x"]),
    },
    optional={
        "id": st.integers() | st.text(max_size=5),
        "params": json_values,
        "result": json_values,
        "error": json_values,
    },
)

FUZZ = settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)


def make(tmp_path):
    return Pipeline(
        load_policy(),
        "fuzz",
        PinStore(tmp_path / "p.db"),
        AuditLog(tmp_path / "a.jsonl", session="f", server="fuzz"),
        taint=TaintStore(tmp_path / "t.db"),
    )


@FUZZ
@given(raw=st.binary(max_size=300))
def test_random_bytes_never_crash(tmp_path, raw):
    pipe = make(tmp_path)
    c = asyncio.run(pipe.from_client(raw + b"\n"))
    s = asyncio.run(pipe.from_server(raw + b"\n"))
    assert c.forward is not None or c.reply is not None  # the client always gets an answer
    if c.forward is not None:  # anything forwarded must be valid JSON
        json.loads(c.forward)
    if s.forward is not None:
        json.loads(s.forward)


@FUZZ
@given(msg=messages, reply=json_values)
def test_structured_messages_never_crash(tmp_path, msg, reply):
    pipe = make(tmp_path)
    out = asyncio.run(pipe.from_client(json.dumps(msg).encode() + b"\n"))
    assert out.forward is not None or out.reply is not None
    if "id" in msg:  # a server reply with arbitrary result shape for the same id
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": reply}
        asyncio.run(pipe.from_server(json.dumps(resp).encode() + b"\n"))
