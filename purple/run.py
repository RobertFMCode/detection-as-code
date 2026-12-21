#!/usr/bin/env python3
"""Purple-team round: run Atomic Red Team tests on the lab's target VM, then score
what Wazuh raised for each one.

    WAZUH_PURPLE_PASSWORD=... python3 purple/run.py            # run the plan and score it
    python3 purple/run.py --dry-run                             # print the commands only
    WAZUH_PURPLE_PASSWORD=... python3 purple/run.py --rescore purple/results/<round>.json

Each test runs over SSH (as root through sudo when Atomic Red Team says it needs it),
waits `settle_seconds`, then runs its cleanup. Its window is from just before it starts
to the end of the wait; cleanup runs outside every window, so its alerts don't count.

Before the tests, a no-op step runs the same way, and the rules it trips (the runner's
own SSH sign-in and sudo) are ignored in every window. A test scores:

  detected     an alert at or above detect_level, or one tagged with its technique
               (network tests also count alerts from the agents they target)
  logged only  other alerts only: the activity is in Wazuh, but nothing calls it out
  missed       no alerts

Results go to purple/results/: <round>.json (everything), <round>.md (the scorecard)
and <round>-layer.json (an ATT&CK Navigator layer).
"""
import argparse
import base64
import datetime as dt
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
CACHE = HERE / ".cache" / "atomic-red-team"
RESULTS = HERE / "results"
TUNNEL_PORT = 19200
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]

UTC = dt.timezone.utc


def now():
    return dt.datetime.now(UTC)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# --- Atomic Red Team definitions -------------------------------------------------------

def fetch_atomics(repo, commit):
    """Check out the pinned commit's atomics/ folder (definitions only, parsed as data)."""
    if not (CACHE / ".git").exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--sparse", "--no-checkout",
                        repo, str(CACHE)], check=True)
        subprocess.run(["git", "-C", str(CACHE), "sparse-checkout", "set", "atomics"], check=True)
    have = subprocess.run(["git", "-C", str(CACHE), "cat-file", "-e", f"{commit}^{{commit}}"],
                          capture_output=True).returncode == 0
    if not have:
        subprocess.run(["git", "-C", str(CACHE), "fetch", "-q", "--filter=blob:none", "origin", commit],
                       check=True)
    subprocess.run(["git", "-C", str(CACHE), "checkout", "-q", "--detach", commit], check=True)
    return CACHE / "atomics"


def load_test(atomics, entry):
    tid, guid = entry["technique"], entry["guid"]
    doc = yaml.safe_load((atomics / tid / f"{tid}.yaml").read_text())
    found = [a for a in doc["atomic_tests"] if a["auto_generated_guid"].startswith(guid)]
    if len(found) != 1:
        sys.exit(f"{tid} {guid}: {len(found)} matching tests in Atomic Red Team")
    a = found[0]
    if "linux" not in a["supported_platforms"] or a["executor"]["name"] not in ("sh", "bash"):
        sys.exit(f"{tid} {guid}: not a Linux shell test")
    args = {k: v.get("default") for k, v in (a.get("input_arguments") or {}).items()}
    unknown = set(entry.get("inputs", {})) - set(args)
    if unknown:
        sys.exit(f"{tid} {guid}: no such inputs {sorted(unknown)}")
    args.update(entry.get("inputs", {}))

    def fill(text):
        text = text or ""
        for k, v in args.items():
            text = text.replace("#{" + k + "}", str(v))
        return text.strip()

    return {
        "technique": tid,
        "guid": a["auto_generated_guid"],
        "name": entry.get("name") or a["name"],
        "art_name": a["name"],
        "wazuh_ids": entry.get("wazuh_ids", []),
        "also_agents": entry.get("also_agents", []),
        "root": bool(a["executor"].get("elevation_required")),
        "setup": entry.get("setup", ""),
        "deps": [(fill(d["prereq_command"]), fill(d["get_prereq_command"])) for d in a.get("dependencies") or []],
        "command": fill(a["executor"]["command"]),
        "cleanup": entry["cleanup"] if "cleanup" in entry else fill(a["executor"].get("cleanup_command")),
        "timeout": entry.get("timeout", 300),
    }


# --- Running on the target ---------------------------------------------------------------

class Target:
    def __init__(self, dest):
        self.dest = dest
        self.ctl = Path(tempfile.mkdtemp(prefix="purple-")) / "ctl"
        self.base = ["ssh", *SSH_OPTS, "-o", "ControlMaster=auto", "-o", f"ControlPath={self.ctl}",
                     "-o", "ControlPersist=15m", dest]

    def run(self, script, root, timeout=300):
        """Run a bash script on the target from stdin, so nothing needs quoting."""
        shell = "sudo -n bash -s" if root else "bash -s"
        try:
            p = subprocess.run(self.base + [shell], input="set +e\n" + script + "\n", text=True,
                               capture_output=True, timeout=timeout)
            return p.returncode, (p.stdout + p.stderr)[-2000:]
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout}s"

    def close(self):
        subprocess.run(["ssh", "-O", "exit", "-o", f"ControlPath={self.ctl}", self.dest],
                       capture_output=True)


def run_step(target, t, settle, log):
    rec = {k: t[k] for k in ("technique", "guid", "name", "art_name", "wazuh_ids", "also_agents", "root")}
    if t["setup"]:
        target.run(t["setup"], t["root"])
    for check, get in t["deps"]:
        if target.run(check, t["root"])[0] != 0:
            target.run(get, t["root"], timeout=600)
            if target.run(check, t["root"])[0] != 0:
                rec.update(status="prerequisite failed", start=iso(now()), end=iso(now()))
                log(f"  prerequisite failed: {check[:80]}")
                return rec
            # Package installs keep running hooks for a while; let them land before the window.
            time.sleep(settle)
    rec["start"] = iso(now() - dt.timedelta(seconds=2))
    rc, out = target.run(t["command"], t["root"], timeout=t["timeout"])
    rec["exit_code"] = rc
    if rc != 0:   # keep output only to explain a failure; a passing test may print secrets
        rec["output"] = out[-500:]
    log(f"  exit {rc}; waiting {settle}s")
    time.sleep(settle)
    rec["end"] = iso(now())
    if t["cleanup"]:
        crc, cout = target.run(t["cleanup"], t["root"])
        rec.update(cleanup_exit=crc)
    time.sleep(5)
    rec["status"] = "ran"
    return rec


# --- Wazuh ----------------------------------------------------------------------------

def search_alerts(cfg, password, agents, start, end):
    """Every alert from these agents between start and end, through an SSH tunnel."""
    tunnel = subprocess.Popen(["ssh", *SSH_OPTS, "-N", "-o", "ExitOnForwardFailure=yes",
                               "-L", f"127.0.0.1:{TUNNEL_PORT}:127.0.0.1:9200", cfg["ssh"]])
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", TUNNEL_PORT), 0.2).close()
                break
            except OSError:
                time.sleep(0.2)
        # The indexer's certificate is self-signed for its own host; the SSH tunnel is
        # what authenticates the server here.
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        body = {
            "size": 10000,
            "sort": [{"timestamp": "asc"}],
            "_source": ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description", "rule.mitre.id",
                        "rule.groups"],
            "query": {"bool": {"filter": [
                {"terms": {"agent.name": sorted(agents)}},
                {"range": {"timestamp": {"gte": start, "lte": end}}},
            ]}},
        }
        auth = base64.b64encode(f"{cfg['user']}:{password}".encode()).decode()
        req = urllib.request.Request(f"https://127.0.0.1:{TUNNEL_PORT}/wazuh-alerts-*/_search",
                                     data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": f"Basic {auth}"})
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            hits = json.load(r)["hits"]["hits"]
    finally:
        tunnel.terminate()
    out = []
    for h in hits:
        s = h["_source"]
        rule = s.get("rule", {})
        out.append({"time": s["timestamp"], "agent": s.get("agent", {}).get("name"), "id": rule.get("id"), "level": rule.get("level", 0),
                    "description": rule.get("description", ""),
                    "mitre": rule.get("mitre", {}).get("id", []), "groups": rule.get("groups", [])})
    return out


def parse_ts(s):
    s = s.replace("Z", "+0000")
    s = re.sub(r"([+-]\d\d):?(\d\d)$", r"\1\2", s)
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z")


def related(ids, wanted):
    """True when an alert's technique is the test's, its parent or one of its sub-techniques."""
    for i in ids:
        for w in wanted:
            if i == w or i.split(".")[0] == w or w.split(".")[0] == i:
                return True
    return False


def score(result, alerts, detect_level):
    b0, b1 = parse_ts(result["baseline"]["start"]), parse_ts(result["baseline"]["end"])
    # Ignore what the runner itself trips: the same rule with the same description. A
    # generic rule ("Command run as root: ...") then still counts for other commands.
    noise = {(a["id"], a["description"]) for a in alerts
             if b0 <= parse_ts(a["time"]) <= b1 and a["agent"] == result["agent"]}
    result["noise_rules"] = sorted({i for i, _ in noise})
    for r in result["tests"]:
        s, e = parse_ts(r["start"]), parse_ts(r["end"])
        agents = {result["agent"], *r.get("also_agents", [])}
        mine = [a for a in alerts if s <= parse_ts(a["time"]) <= e and a["agent"] in agents
                and (a["id"], a["description"]) not in noise]
        wanted = [r["technique"], *r["wazuh_ids"]]
        hits = [a for a in mine if a["level"] >= detect_level or related(a["mitre"], wanted)]
        r["alerts"] = mine
        if r.get("status") != "ran":
            r["verdict"] = "not run"
        else:
            r["verdict"] = "detected" if hits else "logged only" if mine else "missed"
        r["detections"] = sorted({(a["id"], a["level"], a["description"]) for a in hits})
    return result


# --- Reports --------------------------------------------------------------------------

VERDICT_SCORE = {"detected": 2, "logged only": 1, "missed": 0}


def write_reports(result, stem):
    tests = result["tests"]
    counts = {v: sum(t["verdict"] == v for t in tests) for v in ("detected", "logged only", "missed", "not run")}
    lines = [f"# Purple-team round {result['round']}", "",
             f"Target `{result['agent']}`, Atomic Red Team `{result['art_commit'][:7]}`, "
             f"{result['started'][:16].replace('T', ' ')} UTC.", "",
             f"**{counts['detected']} detected, {counts['logged only']} logged only, "
             f"{counts['missed']} missed** of {len(tests)} tests"
             + (f" ({counts['not run']} not run)." if counts["not run"] else "."), "",
             "| Technique | Test | Verdict | What fired |", "|---|---|---|---|"]
    for t in tests:
        fired = "; ".join(f"{i} (level {lv}) {d}" for i, lv, d in t["detections"][:3]) or \
            ("; ".join(sorted({f"{a['id']} (level {a['level']})" for a in t["alerts"]})) or "nothing")
        lines.append(f"| {t['technique']} | {t['name']} | {t['verdict']} | {fired} |")
    lines += ["", f"Ignored as the runner's own activity: rules {', '.join(result['noise_rules']) or 'none'}.", ""]
    (RESULTS / f"{stem}.md").write_text("\n".join(lines))

    best = {}
    for t in tests:
        if t["verdict"] in VERDICT_SCORE:
            best[t["technique"]] = max(best.get(t["technique"], 0), VERDICT_SCORE[t["verdict"]])
    names = {t["technique"]: t["name"] for t in tests}
    layer = {
        "name": f"Home lab purple-team round {result['round']}",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Atomic Red Team tests on a lab target, scored against Wazuh alerts.",
        "techniques": [{"techniqueID": k, "score": v, "comment": names[k],
                        "enabled": True} for k, v in sorted(best.items())],
        "gradient": {"colors": ["#d9534f", "#f0ad4e", "#5cb85c"], "minValue": 0, "maxValue": 2},
        "legendItems": [{"label": "missed", "color": "#d9534f"},
                        {"label": "logged only", "color": "#f0ad4e"},
                        {"label": "detected", "color": "#5cb85c"}],
        "hideDisabled": False,
    }
    (RESULTS / f"{stem}-layer.json").write_text(json.dumps(layer, indent=2) + "\n")
    return counts


# --- Main -----------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--plan", default=str(HERE / "plan.yml"))
    ap.add_argument("--only", nargs="*", help="run only these techniques")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    ap.add_argument("--rescore", help="score an earlier round's JSON again")
    ap.add_argument("--round", help="name for the results files (default: today's date)")
    a = ap.parse_args()

    plan = yaml.safe_load(Path(a.plan).read_text())
    agent, sc = plan["target"]["wazuh_agent"], plan["scoring"]
    log = lambda m: print(m, flush=True)

    if a.rescore:
        result = json.loads(Path(a.rescore).read_text())
        stem = Path(a.rescore).stem
    else:
        atomics = fetch_atomics(plan["atomic_red_team"]["repo"], plan["atomic_red_team"]["commit"])
        entries = [e for e in plan["tests"] if not a.only or e["technique"] in a.only]
        tests = [load_test(atomics, e) for e in entries]
        if a.dry_run:
            for t in tests:
                print(f"## {t['technique']} {t['name']} ({'root' if t['root'] else 'user'})")
                for label in ("setup", "command", "cleanup"):
                    if t[label]:
                        print(f"{label}:\n  " + t[label].replace("\n", "\n  "))
            return
        if not os.environ.get("WAZUH_PURPLE_PASSWORD"):
            sys.exit("set WAZUH_PURPLE_PASSWORD (the read-only indexer account's password)")
        stem = a.round or now().strftime("%Y-%m-%d")
        target = Target(plan["target"]["ssh"])
        result = {"round": stem, "agent": agent, "art_commit": plan["atomic_red_team"]["commit"],
                  "started": iso(now()), "tests": []}
        try:
            log("baseline: the runner's own sign-in and sudo")
            b = {"start": iso(now() - dt.timedelta(seconds=2))}
            target.run("true", root=False)
            target.run("true", root=True)
            time.sleep(sc["settle_seconds"])
            b["end"] = iso(now())
            result["baseline"] = b
            for t in tests:
                log(f"{t['technique']} {t['name']}")
                result["tests"].append(run_step(target, t, sc["settle_seconds"], log))
        finally:
            target.close()
        log("waiting 60s for the last alerts to be indexed")
        time.sleep(60)

    pw = os.environ.get("WAZUH_PURPLE_PASSWORD")
    if not pw:
        sys.exit("set WAZUH_PURPLE_PASSWORD")
    start = result["baseline"]["start"]
    end = iso(parse_ts(result["tests"][-1]["end"]) + dt.timedelta(seconds=5))
    agents = {agent, *(a for t in result["tests"] for a in t.get("also_agents", []))}
    alerts = search_alerts(plan["wazuh"], pw, agents, start, end)
    score(result, alerts, sc["detect_level"])
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{stem}.json").write_text(json.dumps(result, indent=2, default=list) + "\n")
    counts = write_reports(result, stem)
    log(f"{counts['detected']} detected, {counts['logged only']} logged only, {counts['missed']} missed"
        f" -> purple/results/{stem}.md")
    subprocess.run([sys.executable, str(HERE / "coverage.py")], check=False)   # refresh coverage/


if __name__ == "__main__":
    main()
