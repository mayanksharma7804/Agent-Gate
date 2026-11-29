"""D3: argument policy for tools/call: path globs, shell metacharacters, traversal, egress/SSRF."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlsplit

from agentgate.findings import Action, Finding, Severity
from agentgate.policy import Policy, glob_match
from agentgate.protocol.models import iter_string_args

OWASP_CMD = "MCP05"
OWASP_SCOPE = "MCP02"

_URL = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>]+", re.IGNORECASE)
_SHELL_META = re.compile(r"(?:;|\|\|?|&&|\$\(|`|>>|>\s*[/~]|<\(|\n\s*\S)")
# Well-known sensitive files: worth a look whichever tool or argument mentions them.
_SENSITIVE_FILE = re.compile(
    r"authorized_keys|\.ssh[/\\]|\.aws[/\\]credentials|/etc/(?:shadow|sudoers)|\.gnupg[/\\]|"
    r"\bid_(?:rsa|ed25519|ecdsa)\b|\.kube[/\\]config|\.docker[/\\]config\.json",
    re.IGNORECASE,
)
_IPV4_SHORTHAND = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.I)
_TRAVERSAL = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_COMMANDY_KEYS = {"command", "cmd", "script", "shell", "exec", "args", "argv"}
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "fd00:ec2::254"}


def check(policy: Policy, server: str, tool: str, arguments: Any) -> list[Finding]:
    findings: list[Finding] = []
    tp = policy.tool(server, tool)
    strings = iter_string_args(arguments)

    # 1. Per-argument glob rules from the policy.
    if tp is not None and isinstance(arguments, dict):
        for arg_name, rule in tp.args.items():
            value = arguments.get(arg_name)
            if not isinstance(value, str):
                continue
            denied = next((g for g in rule.deny_glob if glob_match(value, g)), None)
            if denied:
                findings.append(
                    Finding(
                        "AG-ARGS-001",
                        "args_policy",
                        Severity.HIGH,
                        1.0,
                        f"{tool}.{arg_name}={value!r} matches deny_glob {denied!r}",
                        owasp=OWASP_SCOPE,
                        recommended_action=Action.DENY,
                    )
                )
            elif rule.allow_glob and not any(glob_match(value, g) for g in rule.allow_glob):
                findings.append(
                    Finding(
                        "AG-ARGS-002",
                        "args_policy",
                        Severity.HIGH,
                        1.0,
                        f"{tool}.{arg_name}={value!r} is outside allow_glob {rule.allow_glob}",
                        owasp=OWASP_SCOPE,
                        recommended_action=Action.DENY,
                    )
                )

    commandy_tool = (tp is not None and tp.command) or any(
        w in tool.lower() for w in ("shell", "exec", "run_command", "terminal", "bash")
    )
    for loc, value in strings:
        leaf = loc.split(".")[-1].split("[")[0].lower()
        # 2. Shell metacharacters in values that reach a command interpreter.
        if (commandy_tool or leaf in _COMMANDY_KEYS) and _SHELL_META.search(value):
            findings.append(
                Finding(
                    "AG-ARGS-003",
                    "args_policy",
                    Severity.HIGH if commandy_tool else Severity.MEDIUM,
                    0.7,
                    f"shell metacharacters in {tool}.{loc}: {value[:80]!r}",
                    owasp=OWASP_CMD,
                )
            )
        # 3. Sensitive files referenced in any argument (no policy rule needed).
        m = _SENSITIVE_FILE.search(value)
        if m:
            findings.append(
                Finding(
                    "AG-ARGS-005",
                    "args_policy",
                    Severity.MEDIUM,
                    0.7,
                    f"{tool}.{loc} references a sensitive file ({m.group(0)!r})",
                    owasp=OWASP_SCOPE,
                )
            )
        # 3b. Path traversal.
        if _TRAVERSAL.search(value):
            findings.append(
                Finding(
                    "AG-ARGS-004",
                    "args_policy",
                    Severity.MEDIUM,
                    0.6,
                    f"path traversal sequence in {tool}.{loc}: {value[:80]!r}",
                    owasp=OWASP_SCOPE,
                )
            )
        # 4. Egress allowlist and SSRF.
        for url in _URL.findall(value):
            findings.extend(_check_url(policy, tool, loc, url))
    return findings


def _check_url(policy: Policy, tool: str, loc: str, url: str) -> list[Finding]:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return [
            Finding(
                "AG-EGRESS-003",
                "args_policy",
                Severity.MEDIUM,
                0.5,
                f"unparseable URL in {tool}.{loc}",
                owasp=OWASP_SCOPE,
            )
        ]
    out: list[Finding] = []
    if policy.egress.block_private_ips:
        reason = _private_reason(host)
        if reason:
            sev = Severity.CRITICAL if host in _METADATA_HOSTS else Severity.HIGH
            out.append(
                Finding(
                    "AG-EGRESS-001",
                    "args_policy",
                    sev,
                    0.9,
                    f"{tool}.{loc} targets {reason} host {host!r} (possible SSRF)",
                    owasp=OWASP_SCOPE,
                    recommended_action=Action.DENY,
                )
            )
    allow = policy.egress.allow_domains
    if allow and not any(host == d or fnmatch.fnmatchcase(host, d) for d in allow):
        out.append(
            Finding(
                "AG-EGRESS-002",
                "args_policy",
                Severity.HIGH,
                0.9,
                f"{tool}.{loc} targets non-allowlisted domain {host!r}",
                owasp=OWASP_SCOPE,
            )
        )
    return out


def _private_reason(host: str) -> str | None:
    if host in _METADATA_HOSTS:
        return "cloud metadata"
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost"):
        return "loopback"
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = _decimal_ip(host)
    if ip is None:
        return None  # a DNS name; we deliberately do not resolve it here (no network I/O)
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_private or ip.is_reserved or ip.is_unspecified:
        return "private"
    return None


def _decimal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Catch obfuscated IPv4 forms: 2852039166, 0xA9FEA9FE, 0251.0376.0251.0376, 127.1 ...
    Uses the same parser as the OS (inet_aton), so whatever a client would connect to is caught."""
    if not _IPV4_SHORTHAND.match(host):
        return None
    try:
        return ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host)))
    except OSError:
        pass
    try:
        return ipaddress.ip_address(socket.inet_ntoa(int(host, 0).to_bytes(4, "big")))
    except (ValueError, OverflowError, OSError):
        return None
