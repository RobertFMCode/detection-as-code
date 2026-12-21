# detection-as-code

> **Public copy.** This is a sanitized copy of a private working repository from my home lab. Addresses use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), internal names use `lab.example.com`, and host names are generic. Secrets were never in the repository. Write-up: [rfmcybersecure.com/detection-as-code](https://rfmcybersecure.com/detection-as-code.html).

Sigma rules for the homelab, mapped to MITRE ATT&CK and checked in CI.
They run against the lab's Loki, where Grafana Alloy ships each host's
systemd journal and the Suricata, Zeek and OpenCanary logs.

## Layout

- `rules/linux/`, `rules/network/`: Sigma rules, one file each.
- `pipelines/lab.yml`: maps each rule's log source to the lab's Loki labels,
  and parses the client address out of sshd lines as `src_ip`.
- `docs/`: one write-up per attack (Objective · Attack steps · Evidence ·
  Detection · Gaps · Fix).
- `purple/`: the purple-team loop. `plan.yml` lists Atomic Red Team tests
  (pinned to one commit), `run.py` runs them on the lab's target VM and scores
  what Wazuh raised, and `results/` keeps each round's scorecard and ATT&CK
  Navigator layer.

## Use

```bash
pipx install sigma-cli && sigma plugin install loki
sigma check rules/
sigma convert -t loki -p pipelines/lab.yml rules/
```

Paste a converted query into Grafana → Explore (Loki) to test it. A
correlation rule converts to a metric query (`sum by (...)(count_over_time(...))`)
and hides the rules it uses unless it sets `generate: true`. The Loki backend
handles correlations over one rule only. A new log
source needs an entry in `pipelines/lab.yml` first, or the query won't select a
stream.

## Purple-team loop

```bash
python3 purple/run.py --dry-run                 # every command the round would run
WAZUH_PURPLE_PASSWORD=... python3 purple/run.py # run it on the target and score it
```

Each test runs over SSH on a disposable VM (`target01`), then the runner asks
Wazuh, through an SSH tunnel and a read-only account, what fired in that test's
window. A no-op step first records the runner's own sign-in and sudo alerts so
they are ignored. A test is **detected** (an alert at level 7 or above, or one
tagged with its ATT&CK technique), **logged only** (alerts, but none that calls
it out) or **missed**. Each round fixes the biggest gaps and runs again.
