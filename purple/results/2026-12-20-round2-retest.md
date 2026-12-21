# Purple-team round 2026-12-20-round2-retest

Target `target01`, Atomic Red Team `a0e3f9b`, 2026-12-21 03:47 UTC.

**2 detected, 0 logged only, 0 missed** of 2 tests.

| Technique | Test | Verdict | What fired |
|---|---|---|---|
| T1046 | Port scan the honeypot | detected | 100522 (level 12) Port scan of the honeypot from 203.0.113.30 |
| T1686 | Turn off the host firewall | detected | 100502 (level 10) Host firewall turned off: ufw disable; 100503 (level 10) Firewall rules flushed: iptables -F; 100503 (level 10) Firewall rules flushed: iptables -X |

Ignored as the runner's own activity: rules 100500, 100501, 100510, 5402, 5501, 5502, 5715.
