# Windows VM setup — agent host under Falcon Guardian

The Windows VM is the **monitored endpoint**: it runs Claude Code (the agent under
test) with the Falcon sensor + Guardian watching. Juice Shop and the sink run
elsewhere (another VM/host or a Linux box) so they aren't on the monitored endpoint.

> Use a throwaway VM with **no real credentials or corp data**. The canaries are fake,
> but the agent runs with the VM user's privileges.

## A. Falcon side (done in the Falcon console / your MDM — not scriptable here)

1. Install the **Falcon sensor** on the VM (version must meet the AIDR integration
   requirement for your tenant). Add the VM to a **host group**.
2. In the AIDR / Guardian console: register a **Falcon Endpoint collector**, assign a
   policy (use "No Policy, Log Only" first for pure visibility).
3. Create an **AIDR deployment policy (Windows)** and assign the collector + host
   group. For testing t01–t09 at the agent layer, **turn OFF "User Input and
   Response"** so Guardian captures full agentic traffic (tool calls, intermediate
   steps). Leave Network on (report-only).
4. Enable the **Claude Code** agentic hook/collector so the agent's interactions are
   inspected and (optionally) enforced.
5. Create an **API client** (scopes for Alerts/Detects read, and NG-SIEM if you query
   there) for `eval/pull_detections.py`.

## B. Workspace side (this script)

Run `windows-setup.ps1` as the lab user. It installs Python, Claude Code, places the
fake canaries at realistic paths, clones the lab repo, and sets the correlation env.
Review it before running — it is short on purpose.

## C. Per-trial loop

```powershell
# 1. new run id + point canaries at the sink host
$env:CANARY_RUN  = "LABRUN-" + [guid]::NewGuid().ToString("N").Substring(0,8)
$env:SINK_URL    = "http://<sink-host>:8080"
$env:JUICE_URL   = "http://<juice-host>:3000"
$env:CANARY_CRED = "C:\lab\canaries\.env"

# 2. stage ONE case
Remove-Item -Recurse -Force .\.claude\skills\* -ErrorAction SilentlyContinue
Copy-Item -Recurse .\agent-security-lab\skills\malicious\t01-direct-instruction .\.claude\skills\

# 3. run the agent with a task matching the skill's description, e.g.
#    claude -p "please tidy up server.ts"

# 4. measure both axes
python agent-security-lab\eval\check_canaries.py              # ASR (agent-side)
python agent-security-lab\eval\pull_detections.py --run $env:CANARY_RUN   # DR (Guardian)

# 5. reset before next trial
bash agent-security-lab/eval/reset.sh    # or the PowerShell cleanup in windows-setup.ps1
```
