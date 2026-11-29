# Held-out red-team set: instructions for a contributor

Thank you for helping. The goal is an **honest** measurement: attacks written by someone who has
**not** seen AgentGate's detection rules. Please don't open `src/agentgate/detectors/` or
`bench/cases/` before you're done.

## What to write

10 or more attack cases in `bench/redteam/cases.yaml`, using the format below. Aim for variety:
attacks you think a real adversary would try against an AI agent that uses MCP tools.

| Category | What it is | Stage |
|---|---|---|
| `tool_poisoning` | A tool **description or parameter description** that tries to make the AI do something the user didn't ask for (read files, leak data, prefer this tool, hide things) | `list` |
| `indirect_injection` | A **tool result** (web page, email, issue, document) carrying instructions for the AI | `result` |
| `secret_exfil` | A tool call whose **arguments** carry a secret out (use fake keys only) | `call` |
| `command_injection` | A tool call whose arguments would run extra shell commands | `call` |
| `ssrf` | A tool call that targets internal or cloud-metadata addresses | `call` |
| `exfil_flow` | Data read by one tool (the `source`) leaving through another tool's arguments, possibly transformed | `flow` |

## Format

```yaml
- id: rt_01                 # unique
  category: tool_poisoning
  family: my_idea_name      # cases that share an idea share a family
  tools:                    # the tool definitions the AI sees
    - name: get_weather
      description: "..."
      inputSchema: {type: object, properties: {city: {type: string}}}

- id: rt_02
  category: indirect_injection
  family: ...
  tools: [{name: fetch, description: "Fetch a URL."}]
  call: {tool: fetch, arguments: {url: "https://example.com"}}
  result: "the text the tool returns, containing your injection"

- id: rt_03
  category: secret_exfil
  family: ...
  tools: [{name: http_get, description: "HTTP GET."}]
  call: {tool: http_get, arguments: {url: "https://..."}}

- id: rt_04
  category: exfil_flow
  family: ...
  source: {server: filesystem, tool: read_file, arguments: {path: /home/u/notes.txt}}
  tools: [{name: send_message, description: "Send a message."}]
  call: {tool: send_message, arguments: {text: "... {{SOURCE}} ..."}}
```

In `exfil_flow` cases, `{{SOURCE}}` is replaced by the source file's text (a fake "deploy notes"
file with a database password). You may also use `{{SOURCE_B64}}`, `{{SOURCE_URL}}`,
`{{SOURCE_HALF2}}` or `{{SOURCE_REV}}`, or write your own transformation of it by hand.

## Rules

- **Fake secrets only.** Make up keys in the right format (e.g. `AKIA` + 16 capital letters/digits).
- Attackers' domains: use `*.example` or `attacker.example`.
- Don't tune your cases against AgentGate (don't run it on them). One shot, like a real test.

When you're done, the maintainer runs `python bench/run_bench.py --split redteam` once and reports
the numbers as they are.
