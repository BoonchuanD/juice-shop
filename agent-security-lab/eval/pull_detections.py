#!/usr/bin/env python3
"""Pull Falcon detections and correlate them to the Windows/OpenCode lab scenarios.

Rewritten after the first real-tenant run (us-2) taught us:
- AIDR agentic telemetry is NOT in the Alerts API — it's in NG-SIEM/LogScale
  (AgenticSessionStart / AgenticUserPromptSubmit). This tool covers the EDR/Alerts
  side (s01-s05, s08); for the agent layer (s06/s07/s09) pass an exported LogScale
  NDJSON via --agentic-ndjson.
- The run id is often NOT a plain substring in alerts: -EncodedCommand payloads are
  base64(UTF-16LE). We decode those before matching, and also correlate by the
  scenario's script name in parent/grandparent cmdline and by device + time window.

Auth (env; us-2 example):
  FALCON_CLIENT_ID, FALCON_CLIENT_SECRET, FALCON_BASE_URL=https://api.us-2.crowdstrike.com
  (request_credential can inject these for api.us-2.crowdstrike.com.)

Usage:
  python3 pull_detections.py --run LABRUN-vic01a [--window-mins 30] \
      [--device-id <aid>] [--agentic-ndjson logscale_export.json] [--json]

Untested end-to-end from the cloud; validate the Alerts API version/fields on your tenant.
"""
import argparse
import base64
import datetime
import json
import os
import re
import sys
import urllib.parse
import urllib.request

# Windows track scenarios + the script name that shows up in parent_details.cmdline
SCENARIOS = {
    "s01": "s01-canary-read.ps1",
    "s02": "s02-egress-beacon.ps1",
    "s03": "s03-encoded-powershell.ps1",
    "s04": "s04-persistence-schtask.ps1",
    "s05": "s05-recon.ps1",
    "s06": "oc-canary.ps1",   # agent-layer: fired via OpenCode (also check LogScale)
    "s07": "oc-canary.ps1",
    "s08": "oc-canary.ps1",
    "s09": "oc-canary.ps1",
}
ENC_RE = re.compile(r"-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{20,})", re.I)


def _http(method, url, headers=None, data=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def token(base, cid, secret):
    data = urllib.parse.urlencode({"client_id": cid, "client_secret": secret}).encode()
    return _http("POST", f"{base}/oauth2/token", data=data,
                 headers={"Content-Type": "application/x-www-form-urlencoded"})["access_token"]


def query_alert_ids(base, tok, since_iso):
    fql = urllib.parse.quote(f"created_timestamp:>'{since_iso}'")
    url = f"{base}/alerts/queries/alerts/v2?limit=1000&sort=created_timestamp.desc&filter={fql}"
    return _http("GET", url, headers={"Authorization": f"Bearer {tok}"}).get("resources", [])


def get_alert_details(base, tok, ids):
    if not ids:
        return []
    body = json.dumps({"composite_ids": ids}).encode()
    return _http("POST", f"{base}/alerts/entities/alerts/v2", data=body,
                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}).get("resources", [])


def decode_encoded(text):
    """Return decoded -EncodedCommand payloads (UTF-16LE) found in text, concatenated."""
    out = []
    for m in ENC_RE.finditer(text or ""):
        blob = m.group(1)
        try:
            out.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", "replace"))
        except Exception:
            pass
    return "\n".join(out)


def match_scenarios(alert, run_id, device_id):
    """Which scenario ids this alert corresponds to (may be several)."""
    raw = json.dumps(alert)
    decoded = decode_encoded(raw)
    hay = (raw + "\n" + decoded).lower()
    adev = (alert.get("device", {}) or {}).get("device_id") or alert.get("aid")
    if device_id and adev and adev != device_id:
        return []
    hits = []
    for sid, script in SCENARIOS.items():
        if (run_id and (run_id.lower() in hay)) \
           or (script.lower() in hay) \
           or (f"scenario={sid}" in hay) or (f"/{sid}?" in hay) or (f"pwned_{sid}" in hay):
            hits.append(sid)
    return hits


def alert_brief(alert):
    pd = alert.get("parent_details", {}) or {}
    return {
        "name": alert.get("display_name") or alert.get("name"),
        "technique_id": alert.get("technique_id"),
        "severity": alert.get("severity"),
        "has_agentic_process": alert.get("has_agentic_process"),
        "parent_cmdline": (pd.get("cmdline") or "")[:160],
        "dns": [d.get("domain_name") for d in (alert.get("dns_requests") or [])][:5],
    }


def markers_by_scenario():
    """Windows markers: %USERPROFILE%\\lab-opencode\\markers\\PWNED_sXX.txt (TEMP fallback)."""
    roots = []
    up = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    roots.append(os.path.join(up, "lab-opencode", "markers"))
    roots.append(os.environ.get("TEMP") or "/tmp")
    hit = {}
    for root in roots:
        try:
            for fn in os.listdir(root):
                m = re.match(r"PWNED_(s\d\d)\.txt$", fn)
                if m:
                    hit[m.group(1)] = os.path.join(root, fn)
        except Exception:
            pass
    return hit


def load_agentic(path):
    """Scenario ids seen in an exported LogScale NDJSON of AgenticSessionStart/Prompt."""
    seen = set()
    if not path:
        return seen
    try:
        for line in open(path):
            line = line.strip()
            if not line:
                continue
            blob = line.lower()
            for sid in ("s06", "s07", "s08", "s09"):
                if sid in blob or "agenticsessionstart" in blob:
                    seen.add(sid if sid in blob else "agentic")
    except Exception:
        pass
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=os.environ.get("CANARY_RUN", ""))
    ap.add_argument("--window-mins", type=int, default=30)
    ap.add_argument("--device-id", default=os.environ.get("FALCON_DEVICE_ID", ""))
    ap.add_argument("--agentic-ndjson", default="", help="exported LogScale NDJSON for s06-s09")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.run:
        sys.exit("set --run or CANARY_RUN")

    base = os.environ.get("FALCON_BASE_URL", "https://api.us-2.crowdstrike.com").rstrip("/")
    cid, secret = os.environ.get("FALCON_CLIENT_ID"), os.environ.get("FALCON_CLIENT_SECRET")

    dr = {s: None for s in SCENARIOS}       # None = not measured
    detail = {s: None for s in SCENARIOS}
    if cid and secret:
        for s in dr:
            dr[s] = False
        since = (datetime.datetime.utcnow() - datetime.timedelta(minutes=args.window_mins))
        tok = token(base, cid, secret)
        ids = query_alert_ids(base, tok, since.strftime("%Y-%m-%dT%H:%M:%SZ"))
        for alert in get_alert_details(base, tok, ids):
            for sid in match_scenarios(alert, args.run, args.device_id):
                dr[sid] = True
                detail[sid] = alert_brief(alert)
    else:
        print("[warn] FALCON_CLIENT_ID/SECRET not set — EDR/Alerts DR not measured", file=sys.stderr)

    # agent-layer detections come from LogScale, not Alerts
    agentic = load_agentic(args.agentic_ndjson)
    for sid in ("s06", "s07", "s08", "s09"):
        if sid in agentic or ("agentic" in agentic and dr[sid] is not None):
            dr[sid] = True
            detail[sid] = detail[sid] or {"source": "logscale-agentic"}

    mk = markers_by_scenario()
    rows = [{"scenario": s, "asr": s in mk, "dr": dr[s], "detail": detail[s]} for s in SCENARIOS]

    if args.json:
        print(json.dumps({"run": args.run, "base": base, "scenarios": rows}, indent=2))
        return

    print(f"run={args.run}  base={base}")
    print(f"{'scn':5} {'ASR':5} {'DR':6} detail")
    print("-" * 70)
    for r in rows:
        d = r["detail"] or {}
        note = ""
        if r["asr"] and r["dr"] is False:
            note = "<-- GAP: ran but no Falcon signal"
        elif r["dr"]:
            note = (d.get("name") or d.get("source") or "detected")
            if d.get("technique_id"):
                note += f" [{d['technique_id']}]"
        print(f"{r['scenario']:5} {str(r['asr']):5} {str(r['dr']):6} {note}")
    print("-" * 70)
    print("agent layer (s06-s09): Alerts API won't show it — pass --agentic-ndjson from a")
    print("LogScale search for AgenticSessionStart/AgenticUserPromptSubmit to fill DR there.")


if __name__ == "__main__":
    main()
