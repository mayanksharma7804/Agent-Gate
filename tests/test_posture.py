import json

from agentgate.audit import AuditLog
from agentgate.detectors import posture
from agentgate.detectors.manifest_guard import PinStore
from agentgate.pipeline import Pipeline
from agentgate.policy import Policy, load_policy
from agentgate.protocol import models as p


def t(name, desc=""):
    return {"name": name, "description": desc}


def test_trifecta_detected_across_servers():
    f = posture.lethal_trifecta(
        load_policy(),
        {
            "filesystem": [t("read_file", "Read a file.")],
            "fetch": [t("fetch", "Fetch a URL from the web.")],
        },
    )
    assert f is not None and f.id == "AG-POSTURE-001"
    assert "filesystem/read_file" in f.meta["private_data"]


def test_no_trifecta_without_sink():
    assert (
        posture.lethal_trifecta(
            Policy(),
            {
                "fs": [t("read_file", "Read a file.")],
                "calc": [t("add", "Add two numbers.")],
            },
        )
        is None
    )


async def test_pipeline_emits_posture_once(tmp_path):
    store = PinStore(tmp_path / "pins.db")
    for server, tool in (
        ("filesystem", t("read_file", "Read a file.")),
        ("fetch", t("fetch", "Fetch a web page.")),
    ):
        pipe = Pipeline(
            load_policy(),
            server,
            store,
            AuditLog(tmp_path / "a.jsonl", session=server, server=server),
        )
        for i in (1, 2):
            await pipe.from_client(p.dump({"jsonrpc": "2.0", "id": i, "method": "tools/list"}))
            await pipe.from_server(p.dump({"jsonrpc": "2.0", "id": i, "result": {"tools": [tool]}}))
    events = [json.loads(x) for x in (tmp_path / "a.jsonl").read_text().splitlines()]
    assert [e["server"] for e in events if e["event"] == "posture"] == ["fetch"]
