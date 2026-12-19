# SSH failed password

**Rule:** [rules/linux/ssh_failed_password.yml](../rules/linux/ssh_failed_password.yml)

## Objective

Catch password guessing over SSH on lab hosts (ATT&CK T1110, Brute Force).

## Attack steps

On 2026-12-16, one SSH login from the ThinkPad (192.0.2.20) to pve with
password authentication only, a made-up user `sigmatest` and a wrong password.

## Evidence

pve's journal, shipped to Loki by Alloy:

```
Failed password for invalid user sigmatest from 192.0.2.20 port 48930 ssh2
```

## Detection

`sigma convert -t loki -p pipelines/lab.yml rules/` gives

```
{unit=`ssh.service`} |~ `(?i)Failed\ password`
```

which returned that line in Grafana's Loki data source.

## Gaps

- Since 2026-12-17 every lab host accepts SSH keys only, pve included
  (homelab-iac pull request #21), so this rule can't fire anywhere now. It stays
  as a tripwire in case password sign-in comes back on any host.
- Key-only hosts log failures as `Connection closed by authenticating user ...
  [preauth]`, which this rule doesn't cover.
- One line is one attempt: the rule has no threshold, so it alerts on a single
  typo as readily as on a brute force run.

## Fix

- Done 2026-12-17: password sign-in turned off on pve (homelab-iac #21).
- Failed key sign-ins, the failure the key-only hosts actually log, are covered
  by [ssh_failed_key_signin.yml](../rules/linux/ssh_failed_key_signin.yml).
- Add a Sigma correlation rule (event count per source address) for brute force,
  and alert on that rather than single lines.
