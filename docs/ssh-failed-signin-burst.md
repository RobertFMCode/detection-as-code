# Burst of failed SSH sign-ins

**Rule:** [rules/linux/ssh_failed_signin_burst.yml](../rules/linux/ssh_failed_signin_burst.yml),
a Sigma `event_count` correlation over
[ssh_failed_key_signin](../rules/linux/ssh_failed_key_signin.yml).

## Objective

Tell brute force and sweeps apart from one mistyped key or user name: five or
more failed or refused SSH sign-ins from one address within 10 minutes, on any
mix of lab hosts (ATT&CK T1110).

## Attack steps

On 2026-12-17, six SSH connections in a row from the ThinkPad (192.0.2.20) to
monitoring (198.51.100.60) as `root`, each offering one throwaway ed25519 key no
host knows (deleted afterwards).

## Evidence

The first four were refused normally; monitoring's OpenSSH 10.0 then dropped
the next two before sign-in because of its PerSourcePenalties defaults
(`authfail:5`):

```
Connection closed by authenticating user root 192.0.2.20 port 39554 [preauth]
Connection closed by authenticating user root 192.0.2.20 port 39562 [preauth]
Connection closed by authenticating user root 192.0.2.20 port 39566 [preauth]
Connection closed by authenticating user root 192.0.2.20 port 39576 [preauth]
drop connection #0 from [192.0.2.20]:39580 on [198.51.100.60]:22 penalty: failed authentication
drop connection #0 from [192.0.2.20]:39594 on [198.51.100.60]:22 penalty: failed authentication
```

So on hosts with OpenSSH 9.8 or later, a fast run shows mostly as `drop
connection` lines after the first few failures. The base rule now matches them
too; without them this test would have counted 4 and stayed under the
threshold.

## Detection

`sigma convert -t loki -p pipelines/lab.yml rules/` gives (keywords shortened):

```
sum by (src_ip) (count_over_time({unit=`ssh.service`} | regexp `(?P<src_ip>\d+\.\d+\.\d+\.\d+)(?:\]:| port )` |~ `(?i)Connection\ closed\ by\ authenticating\ user|...|penalty:\ failed\ authentication` [10m])) >= 5
```

Run in Loki right after the test it returned `{src_ip="192.0.2.20"} 6`. The
regexp reads the client address from both line formats; in the `drop
connection` line it takes the `from` address, not the host's own.

Over the 30 days before the test, the highest 10-minute count was 8, from the
ThinkPad on 2026-12-16 at 20:40: a check of which hosts accept passwords, one
made-up user sign-in on each of the seven hosts. That is a sweep across hosts
and is the kind of thing the rule should flag. Nothing else came close.

## Gaps

- Since 2026-12-17 Grafana runs it every minute and pushes to the homelab ntfy
  topic (homelab-iac pull request #22). The alert's query is the `sigma
  convert` output pasted in, so after changing this rule, paste the new
  query into `roles/compose_stack/files/monitoring/grafana/alerting/ssh.yml`.
- A slow run, under 5 attempts in any 10 minutes, stays under the threshold.
- The Loki backend can't correlate several rules, so everything the burst should
  count has to be in the one base rule.
- The address parser is IPv4 only; the lab has no IPv6 on SSH today.
- Ubuntu 24.04 hosts (wazuh, the honeypot) run OpenSSH 9.6, without penalties, so a run
  against them shows as failed sign-ins only. The rule counts both.

## Fix

- Done: Grafana alert rule "Burst of failed SSH sign-ins" posting to ntfy.
  Tested the same day: six wrong-key sign-ins gave the push "🚨 Burst of failed
  SSH sign-ins: 192.0.2.20: 6 failed or refused SSH sign-ins in 10 minutes",
  and "✅ Over: …" about 10 minutes after the last failure.
- Optionally a slower second threshold (for example 20 in an hour).
