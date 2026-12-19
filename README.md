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
