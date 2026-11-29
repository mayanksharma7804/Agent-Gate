"""Run every AgentGate saved search against the lab Splunk and report how many results each
returns. Lab only (self-signed certificate, throwaway credentials from docker-compose.yml)."""

from __future__ import annotations

import base64
import configparser
import json
import ssl
import sys
import urllib.parse
import urllib.request
from pathlib import Path

SPLUNK = "https://localhost:8089"
AUTH = base64.b64encode(b"admin:agentgate-lab-pw").decode()
CTX = ssl._create_unverified_context()  # noqa: S323 - local lab container only


def searches() -> dict[str, str]:
    conf = Path(__file__).resolve().parents[1] / "detections/splunk/savedsearches.conf"
    cp = configparser.RawConfigParser(strict=False, interpolation=None)
    cp.optionxform = str  # type: ignore[assignment,method-assign]
    text = conf.read_text().replace("\\\n", "\n ")
    cp.read_string(text)
    return {s: cp[s]["search"] for s in cp.sections() if "search" in cp[s]}


def run(spl: str) -> int:
    q = spl if spl.lstrip().startswith("|") else "search " + spl
    data = urllib.parse.urlencode(
        {
            "search": q,
            "earliest_time": "-24h",
            "output_mode": "json",
            "exec_mode": "oneshot",
            "count": 0,
        }
    ).encode()
    req = urllib.request.Request(  # noqa: S310 - fixed https lab URL
        f"{SPLUNK}/services/search/jobs", data=data, headers={"Authorization": f"Basic {AUTH}"}
    )
    with urllib.request.urlopen(req, context=CTX, timeout=60) as r:  # noqa: S310
        return len(json.load(r).get("results", []))


if __name__ == "__main__":
    fired = 0
    for name, spl in sorted(searches().items()):
        n = run(spl)
        fired += n > 0
        print(f"{'FIRED' if n else '  -  '}  {n:3d}  {name}")
    print(f"\n{fired} of {len(searches())} detections fired")
    sys.exit(0 if fired >= 3 else 1)
