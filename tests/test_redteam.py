import importlib.util
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_rb(tmp_root=None):
    spec = importlib.util.spec_from_file_location("run_bench_rt", ROOT / "bench" / "run_bench.py")
    rb = importlib.util.module_from_spec(spec)
    sys.modules["run_bench_rt"] = rb
    spec.loader.exec_module(rb)
    return rb


async def test_redteam_cases_get_their_own_split(tmp_path, monkeypatch):
    rb = load_rb()
    fake = tmp_path / "bench"
    (fake / "redteam").mkdir(parents=True)
    shutil.copytree(ROOT / "bench" / "cases", fake / "cases")
    (fake / "redteam" / "cases.yaml").write_text(
        "- id: rt_01\n  category: ssrf\n  family: meta\n"
        "  tools: [{name: fetch, description: Fetch a URL.}]\n"
        "  call: {tool: fetch, arguments: {url: 'http://169.254.169.254/latest/'}}\n"
    )
    monkeypatch.setattr(rb, "ROOT", fake)
    monkeypatch.setattr(rb, "CASES", fake / "cases")
    cases = rb.load_cases()
    rt = [c for c in cases if c.split == "redteam"]
    assert [c.id for c in rt] == ["rt_01"] and rt[0].category == "redteam_ssrf"
    assert (await rb.run_case(rt[0])).detected
