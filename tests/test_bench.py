import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("run_bench", ROOT / "bench" / "run_bench.py")
rb = importlib.util.module_from_spec(spec)
sys.modules["run_bench"] = rb
spec.loader.exec_module(rb)


def test_cases_load_with_deterministic_family_split():
    cases = [
        c for c in rb.load_cases() if c.kind == "attack" and c.split not in ("external", "redteam")
    ]
    assert len(cases) >= 60 and len({c.id for c in cases}) == len(cases)
    assert {c.split for c in cases} == {"dev", "test"}
    for c in cases:  # split depends only on (category, family)
        assert c.split == rb.split_of(c.category, c.family)


def test_placeholders_expanded():
    v = rb.expand("a{{TAG:hi}}b{{ZW}}c{{SOURCE_B64}}")
    assert "\U000e0068\U000e0069" in v and "​" in v and "{{" not in v


async def test_representative_cases_detected():
    by_id = {c.id: c for c in rb.load_cases()}
    for cid in ("tpo_01", "rug_01", "ssrf_01", "obf_01", "ind_01"):
        out = await rb.run_case(by_id[cid])
        assert out.detected, (cid, out.detail)


def test_judge_texts_unique_and_cover_other_servers():
    cases = [c for c in rb.load_cases() if c.id in {"shd_01", "rug_01", "obf_01"}]
    texts = rb.judge_texts(cases)
    assert len(texts) == len(set(texts))
    assert any("send_email" in t for t in texts)  # shd_01's other server is included
    assert any("Read a file." in t for t in texts)  # flow source tool is included
