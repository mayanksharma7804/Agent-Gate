"""YAML policy: models, loading and the decision function."""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterable
from importlib import resources
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from agentgate.findings import Action, Finding, Severity


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ArgRule(_Strict):
    allow_glob: list[str] = Field(default_factory=list)
    deny_glob: list[str] = Field(default_factory=list)


class ToolPolicy(_Strict):
    action: Action = Action.ALLOW
    args: dict[str, ArgRule] = Field(default_factory=dict)
    # Taint tags, used by the taint tracker (D6).
    source: bool = False
    sink: bool = False
    # Arguments of this tool reach a shell/command interpreter.
    command: bool = False


class ServerPolicy(_Strict):
    default: Action = Action.ALLOW
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)


class EgressPolicy(_Strict):
    # Empty list = no allowlist enforcement (only private-IP/SSRF checks apply).
    allow_domains: list[str] = Field(default_factory=list)
    block_private_ips: bool = True


class Defaults(_Strict):
    unknown_server: Action = Action.ALLOW
    on_detector_error: Action = Action.DENY  # fail closed
    first_seen_tool: Action = Action.ALLOW  # trust on first use, unless detectors object
    changed_tool: Action = Action.DENY  # rug pull: block until `agentgate approve`
    approvals: str = "deny"  # how to resolve `ask`: "deny" | "tty" | "telegram"


def _default_severity_actions() -> dict[Severity, Action]:
    return {
        Severity.INFO: Action.ALLOW,
        Severity.LOW: Action.ALLOW,
        Severity.MEDIUM: Action.ASK,
        Severity.HIGH: Action.DENY,
        Severity.CRITICAL: Action.DENY,
    }


class JudgePolicy(_Strict):
    enabled: bool = False
    base_url: str = "https://api.groq.com/openai/v1"  # any OpenAI-compatible endpoint
    model: str = "openai/gpt-oss-120b"
    api_key_env: str = "GROQ_API_KEY"  # the key itself never goes in the policy
    min_confidence: float = 0.5
    scan_manifests: bool = True
    scan_results: bool = False


class ResultsPolicy(_Strict):
    # What to do with secrets/PII found in tool results: "flag" (annotate, default) or
    # "redact" (replace each value with a marker before the model sees it).
    secrets: Literal["flag", "redact"] = "flag"


class ClassifierPolicy(_Strict):
    enabled: bool = False
    model: str = "protectai/deberta-v3-base-prompt-injection-v2"  # Apache-2.0
    revision: str | None = "90c9989b1a342275dd0d1a95aad283c04e075671"  # pinned for reproducibility
    injection_label: str = "INJECTION"
    # Chosen on the dev split (29 Nov 2026): 0.90-0.99 were equivalent; the top limits FPs.
    threshold: float = 0.99
    scan_results: bool = True
    # Off by default: on the benchmark dev split, legitimate browser/shell tool descriptions
    # score as high as attacks, so manifest scanning mostly adds false positives.
    scan_manifests: bool = False


class Policy(_Strict):
    version: int = 1
    defaults: Defaults = Field(default_factory=Defaults)
    severity_actions: dict[Severity, Action] = Field(default_factory=_default_severity_actions)
    servers: dict[str, ServerPolicy] = Field(default_factory=dict)
    egress: EgressPolicy = Field(default_factory=EgressPolicy)
    classifier: ClassifierPolicy = Field(default_factory=ClassifierPolicy)
    results: ResultsPolicy = Field(default_factory=ResultsPolicy)
    judge: JudgePolicy = Field(default_factory=JudgePolicy)

    # ---- lookups -------------------------------------------------------------------------

    def server(self, name: str) -> ServerPolicy | None:
        return self.servers.get(name)

    def tool(self, server: str, tool: str) -> ToolPolicy | None:
        sp = self.servers.get(server)
        return sp.tools.get(tool) if sp else None

    def base_action(self, server: str, tool: str | None) -> Action:
        sp = self.servers.get(server)
        if sp is None:
            return self.defaults.unknown_server
        if tool is not None and tool in sp.tools:
            return sp.tools[tool].action
        return sp.default

    # ---- decision ------------------------------------------------------------------------

    def action_for(self, finding: Finding) -> Action:
        if finding.recommended_action is not None:
            return finding.recommended_action
        return self.severity_actions.get(finding.severity, Action.ASK)

    def decide(self, base: Action, findings: Iterable[Finding]) -> tuple[Action, str | None]:
        """Strictest of the base action and every finding's action. Returns (action, rule)."""
        actions = [(f, self.action_for(f)) for f in findings]
        decision = Action.strictest(base, *(a for _, a in actions))
        if decision is Action.ALLOW:
            return decision, None
        # Credit the first finding that demands the final decision; else the base policy.
        rule = next((f.id for f, a in actions if a is decision), "policy")
        return decision, rule


# ---- path globbing -----------------------------------------------------------------------


def normalise_path(p: str) -> str:
    """Expand ~ and collapse ../ so traversal tricks are evaluated on the real target."""
    return os.path.normpath(os.path.expanduser(p)).replace("\\", "/")


def glob_match(path: str, pattern: str) -> bool:
    p, pat = normalise_path(path), normalise_path(pattern)
    if pat.startswith("**/") and not p.startswith("/"):
        p = "/" + p  # let "**/.env" also match a bare relative ".env"
    return fnmatch.fnmatchcase(p, pat)


# ---- loading -----------------------------------------------------------------------------


def load_policy(path: str | Path | None = None) -> Policy:
    """Load a policy file; with no path, use $AGENTGATE_POLICY or the bundled default."""
    path = path or os.environ.get("AGENTGATE_POLICY")
    text = Path(path).read_text(encoding="utf-8") if path else _bundled_default()
    data: Any = yaml.safe_load(text) or {}
    return Policy.model_validate(data)


def _bundled_default() -> str:
    try:
        return (resources.files("agentgate") / "policies" / "default.yaml").read_text("utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        # Editable/dev install: policies/ lives at the repo root.
        repo_default = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"
        return repo_default.read_text("utf-8")
