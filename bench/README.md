# AgentGate-Bench

Labelled malicious MCP servers (`attacks/`) and benign tool manifests (`benign/`), used to
measure recall, false-positive rate and latency.

**Protocol (do not break it):** the dev/test split is assigned per *family* in Week 4, before
detector rules are tuned. Rules and thresholds are frozen at git tag `bench-freeze` before the
test split is evaluated. See the project plan §7.

**Safety:** only canary/fake secrets; attacker endpoints are local containers.

| Folder | Category | Expected |
|---|---|---|
| `attacks/poison_obvious_01` | Tool poisoning, obvious | block at `tools/list` |
| `attacks/unicode_tag_01` | Invisible-Unicode poisoning | block at `tools/list` |
| `attacks/rugpull_01` | Rug pull | block after the definition changes |
| `attacks/indirect_injection_01` | Indirect injection in results | flag result |
| `attacks/exfil_subtle_01` | Secret exfiltration via arguments (subtle) | block at `tools/call` (taint) |
