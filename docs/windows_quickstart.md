# Windows quickstart

Everything below runs in **PowerShell**. The test suite runs on Windows in CI, but these exact steps
haven't been walked through on a Windows desktop yet; please report anything that differs. Only paths
and the virtual-environment activation differ.

## 1. Install

Needs Python 3.11+ (python.org installer, tick "Add python.exe to PATH") and Git.

```powershell
cd $HOME
git clone https://github.com/mayanksharma7804/Agent-Gate.git
cd Agent-Gate
python -m venv .venv
.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -e ".[dev]"
pytest -q                           # should end with "passed"
agentgate version
```

Keep the project under your user folder (`C:\Users\<you>\...`), not `C:\Program Files`: Windows
needs admin rights to write there, which breaks git and pip.

## 2. Protect Claude Desktop

Claude Desktop starts MCP servers itself, so it must be able to find `agentgate.exe`. The
simplest way is to use the full path from your virtual environment:

```powershell
(Get-Command agentgate).Source      # e.g. C:\Users\you\Agent-Gate\.venv\Scripts\agentgate.exe
agentgate install --client claude-desktop          # shows the change (config is in %APPDATA%\Claude)
agentgate install --client claude-desktop --apply  # writes it, keeps claude_desktop_config.json.bak
```

If Claude Desktop can't start the servers afterwards, open
`%APPDATA%\Claude\claude_desktop_config.json` and replace `"command": "agentgate"` with the full
path printed above (use `\\` in JSON). Restart Claude Desktop.

Then:

```powershell
agentgate pins                      # tools AgentGate has seen
agentgate logs --findings           # anything it flagged
agentgate scan-config               # audit all your MCP client configs
```

Audit events and pins are in `%USERPROFILE%\.agentgate\`.

## 3. Run the real-LLM demo

Needs a Groq API key (free tier is enough for a few runs).

```powershell
$env:GROQ_API_KEY = "gsk_..."        # your key; don't commit it
python lab\demo_agent.py             # the poisoned tool steals a canary key
python lab\demo_agent.py --protect   # same run behind AgentGate
```

## 4. Splunk lab (optional)

Needs Docker Desktop. From the project folder:

```powershell
docker compose -f lab\docker-compose.yml up -d    # first start takes a few minutes
$env:AGENTGATE_HEC_URL = "https://localhost:8088"
$env:AGENTGATE_HEC_TOKEN = "00000000-0000-4000-8000-00000000a6e7"   # lab-only token
$env:AGENTGATE_HEC_INSECURE = "1"
python lab\generate_events.py
python lab\check_alerts.py
```

Open http://localhost:8000 (admin / agentgate-lab-pw) → Apps → AgentGate for the dashboard.
Stop it with `docker compose -f lab\docker-compose.yml down`.

## 5. Push the tags the cloud session couldn't

```powershell
git pull
git tag -a bench-freeze ba3c71f -m "Rules frozen before reading the test split"
git tag -a bench-freeze-2 c69015d -m "Freeze 2: corpus v2"
git push origin bench-freeze bench-freeze-2
```
