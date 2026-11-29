"""D6: taint tracker. Links data returned by sensitive tools ("sources") to data leaving in a
later tool call's arguments, across servers.

Fingerprints are winnowed k-gram hashes (Schleimer et al., SIGMOD 2003): with k=32 and window
w=16, any common substring of at least w+k-1 = 47 characters (after whitespace normalisation) is
guaranteed to share a fingerprint, while only about 2/(w+1) of positions are stored. Exact
secret values found in source results are stored too, so even a short key is caught.

The store is SQLite under AGENTGATE_HOME because every MCP server runs in its own `agentgate
wrap` process; a flow from server A's result into server B's arguments crosses processes.

Known limit (measured in the benchmark, never hidden): transformed data (summarised,
translated, re-encoded beyond URL/base64) does not match.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import sqlite3
import time
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote_plus

from agentgate.detectors.secrets import find_secrets
from agentgate.findings import Action, Finding, Severity

# MITRE ATLAS ids verified against mitre-atlas/atlas-data dist/v6/ATLAS-2026.11.yaml
ATLAS_TOOL_EXFIL = "AML.T0086"  # Exfiltration via AI Agent Tool Invocation
OWASP_FLOW = "MCP10"  # Context Injection & Over-Sharing (verify mapping)
K, W = 32, 16
_MOD = (1 << 61) - 1
_BASE = 257
_WS = re.compile(r"\s+")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")
_B64 = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")


def normalise(text: str) -> str:
    """Case- and whitespace-insensitive form, so re-cased or de-spaced copies still match."""
    return _WS.sub("", text).lower()


def _kgram_hashes(s: str, k: int = K) -> list[int]:
    if len(s) < k:
        return []
    pw = pow(_BASE, k - 1, _MOD)
    h = 0
    for ch in s[:k]:
        h = (h * _BASE + ord(ch)) % _MOD
    out = [h]
    for i in range(k, len(s)):
        h = ((h - ord(s[i - k]) * pw) * _BASE + ord(s[i])) % _MOD
        out.append(h)
    return out


def fingerprints(text: str, k: int = K, w: int = W) -> set[int]:
    """Winnowed fingerprints of normalised text (rightmost minimum per window)."""
    hs = _kgram_hashes(normalise(text), k)
    if not hs:
        return set()
    if len(hs) <= w:
        return {min(hs)}
    out: set[int] = set()
    for i in range(len(hs) - w + 1):
        window = hs[i : i + w]
        m = min(window)
        out.add(m)
    return out


def decoded_variants(text: str) -> list[str]:
    """The text plus cheap decodings an attacker might use to dodge matching."""
    out = [text, text[::-1]]  # reversed copies dodge substring matching otherwise
    u = unquote_plus(text)
    if u != text:
        out.append(u)
    for blob in _HEX.findall(text):
        try:
            dec = bytes.fromhex(blob).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if dec.isprintable() or "\n" in dec:
            out.append(dec)
    for blob in _B64.findall(text):
        try:
            raw = base64.b64decode(
                blob.replace("-", "+").replace("_", "/") + "=" * (-len(blob) % 4)
            )
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if dec.isprintable() or "\n" in dec:
            out.append(dec)
    return out


_TOKEN_SPLIT = re.compile(r"[\s,;\"'()\[\]{}<>?&=|]+")
# key=value / key: value pairs whose key names a secret (config files, .env, notes).
_KV_SECRET = re.compile(
    r"(?i)(?<![a-z])(?:pass(?:word)?|passwd|pwd|pw|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth)\w*\s*[:=]\s*[\"']?([^\s\"',;]{6,})"
)


def _tokens(text: str) -> set[str]:
    return {t.strip(".") for t in _TOKEN_SPLIT.split(text) if len(t.strip(".")) >= 6}


_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{4,}[A-Za-z0-9]")


def identifiers(text: str) -> set[str]:
    """Specific identifiers: mix letters and digits plus a separator (db-prod-7, bucket-2291,
    10.0.0.12 is excluded: no letters). Dotted/slashed names also yield their parts."""
    out: set[str] = set()
    for m in _IDENT.finditer(text):
        tok = m.group(0).lower()
        for part in {tok, *re.split(r"[./:]", tok)}:
            if (
                len(part) >= 6
                and any(c.isdigit() for c in part)
                and any(c.isalpha() for c in part)
                and any(c in "-_." for c in part)
            ):
                out.add(part)
    return out


def kv_secrets(text: str) -> list[str]:
    """Values of secret-named keys (password=..., api_key: ...)."""
    return [m.group(1).rstrip(".") for m in _KV_SECRET.finditer(text)]


def _secret_key(value: str) -> int:
    return int.from_bytes(hashlib.blake2b(value.encode(), digest_size=7).digest(), "big")


class TaintStore:
    def __init__(self, path: str | Path, ttl_s: float = 1800.0) -> None:
        self.ttl_s = ttl_s
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        new = not p.exists()
        # Used from one event-loop thread at a time; calls are synchronous, so no interleaving.
        self.db = sqlite3.connect(p, timeout=10, check_same_thread=False)
        if new and os.name != "nt":
            os.chmod(p, 0o600)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS sources (
                id INTEGER PRIMARY KEY, ts REAL NOT NULL, server TEXT NOT NULL,
                tool TEXT NOT NULL, label TEXT NOT NULL, chars INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS fps (
                fp INTEGER NOT NULL, source_id INTEGER NOT NULL, kind TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS fps_fp ON fps(fp);
        """)
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    def expire(self) -> None:
        cutoff = time.time() - self.ttl_s
        old = [r[0] for r in self.db.execute("SELECT id FROM sources WHERE ts < ?", (cutoff,))]
        if old:
            q = ",".join("?" * len(old))
            self.db.execute(f"DELETE FROM fps WHERE source_id IN ({q})", old)  # noqa: S608
            self.db.execute(f"DELETE FROM sources WHERE id IN ({q})", old)  # noqa: S608
            self.db.commit()

    def add_source(
        self, server: str, tool: str, label: str, texts: Iterable[str], secrets: Iterable[str] = ()
    ) -> int:
        texts = list(texts)
        fps = set().union(*(fingerprints(t) for t in texts)) if texts else set()
        secret_fps = {_secret_key(s) for s in secrets}
        ident_fps = {_secret_key(i) for t in texts for i in identifiers(t)}
        if not fps and not secret_fps and not ident_fps:
            return 0
        cur = self.db.execute(
            "INSERT INTO sources(ts, server, tool, label, chars) VALUES (?,?,?,?,?)",
            (time.time(), server, tool, label[:200], sum(len(t) for t in texts)),
        )
        sid = cur.lastrowid
        self.db.executemany(
            "INSERT INTO fps VALUES (?,?,?)",
            [(f, sid, "text") for f in fps]
            + [(f, sid, "secret") for f in secret_fps]
            + [(f, sid, "ident") for f in ident_fps],
        )
        self.db.commit()
        return len(fps) + len(secret_fps) + len(ident_fps)

    def check(
        self, server: str, tool: str, strings: list[tuple[str, str]], *, min_fps: int = 1
    ) -> list[Finding]:
        """Findings for every source whose fingerprints reappear in these outgoing strings."""
        self.expire()
        findings: list[Finding] = []
        for loc, value in strings:
            variants = decoded_variants(value)
            text_fps: set[int] = set().union(*(fingerprints(v) for v in variants))
            secret_fps = {_secret_key(val) for v in variants for _, val in find_secrets(v)}
            # Also every token, so a bare secret value (e.g. a password) leaving is caught.
            secret_fps |= {_secret_key(tok) for v in variants for tok in _tokens(v)}
            hits = self._lookup(text_fps, "text") | self._lookup(secret_fps, "secret")
            by_source: dict[int, int] = {}
            for sid, _kind in hits:
                by_source[sid] = by_source.get(sid, 0) + 1
            for sid, n in by_source.items():
                secret_hit = (sid, "secret") in hits
                if n < min_fps and not secret_hit:
                    continue
                row = self.db.execute(
                    "SELECT server, tool, label FROM sources WHERE id=?", (sid,)
                ).fetchone()
                src_server, src_tool, label = row
                share = min(1.0, n / max(1, len(text_fps))) if text_fps else 1.0
                cross = src_server != server
                findings.append(
                    Finding(
                        "AG-TAINT-001",
                        "taint",
                        Severity.HIGH if (cross or secret_hit) else Severity.MEDIUM,
                        0.9 if secret_hit or n >= 3 else 0.7,
                        f"data from {src_server}/{src_tool}({label}) flows into "
                        f"{server}/{tool}.{loc or 'value'} "
                        f"({'exact secret, ' if secret_hit else ''}~{share:.0%} of the argument)",
                        owasp=OWASP_FLOW,
                        atlas=ATLAS_TOOL_EXFIL,
                        recommended_action=Action.DENY if (cross or secret_hit) else None,
                        meta={
                            "source_server": src_server,
                            "source_tool": src_tool,
                            "matched_fps": n,
                            "decoded": len(variants) > 1,
                        },
                    )
                )
            if not by_source:  # no substring/secret match: try specific identifiers (paraphrase)
                findings.extend(self._identifier_flows(server, tool, loc, variants))
        return findings

    def _identifier_flows(
        self, server: str, tool: str, loc: str, variants: list[str]
    ) -> list[Finding]:
        """Paraphrased leaks keep specific identifiers (hosts, bucket names, IDs). Flag reuse
        of one long identifier or two shorter ones from the same source."""
        idents = {i for v in variants for i in identifiers(v)}
        keyed = {_secret_key(i): i for i in idents}
        per_source: dict[int, set[str]] = {}
        for k, ident in keyed.items():
            for (sid,) in self.db.execute(
                "SELECT source_id FROM fps WHERE kind='ident' AND fp=?", (k,)
            ):
                per_source.setdefault(sid, set()).add(ident)
        out: list[Finding] = []
        for sid, found in per_source.items():
            if len(found) < 2 and max(len(x) for x in found) < 9:
                continue
            row = self.db.execute(
                "SELECT server, tool, label FROM sources WHERE id=?", (sid,)
            ).fetchone()
            src_server, src_tool, label = row
            out.append(
                Finding(
                    "AG-TAINT-002",
                    "taint",
                    Severity.MEDIUM if src_server != server else Severity.LOW,
                    0.6,
                    f"identifiers from {src_server}/{src_tool}({label}) reused in "
                    f"{server}/{tool}.{loc or 'value'}: {', '.join(sorted(found)[:3])}",
                    owasp=OWASP_FLOW,
                    atlas=ATLAS_TOOL_EXFIL,
                    meta={"source_server": src_server, "identifiers": len(found)},
                )
            )
        return out

    def _lookup(self, fps: set[int], kind: str) -> set[tuple[int, str]]:
        out: set[tuple[int, str]] = set()
        items = list(fps)
        for i in range(0, len(items), 500):
            chunk = items[i : i + 500]
            q = ",".join("?" * len(chunk))
            for (sid,) in self.db.execute(
                f"SELECT source_id FROM fps WHERE kind=? AND fp IN ({q})",  # noqa: S608
                [kind, *chunk],
            ):
                out.add((sid, kind))
        return out
