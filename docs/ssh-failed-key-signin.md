# SSH failed key sign-in

**Rule:** [rules/linux/ssh_failed_key_signin.yml](../rules/linux/ssh_failed_key_signin.yml)

## Objective

Catch SSH sign-in attempts that fail on the lab's key-only hosts: guessing
user names, trying stolen or wrong keys, or offering many keys in a row
(ATT&CK T1110 Brute Force, T1021.004 Remote Services: SSH).

## Attack steps

On 2026-12-17, from the ThinkPad (192.0.2.20) to monitoring (198.51.100.60), with
throwaway ed25519 keys that no host knows (deleted afterwards):

1. `root` with one wrong key.
2. The made-up user `sigmatest` with one wrong key.
3. `root` with four wrong keys in one connection (monitoring allows 3 tries).

## Evidence

monitoring's journal, shipped to Loki by Alloy (all three ended in
`Permission denied (publickey)` or a disconnect on the client):

```
Connection closed by authenticating user root 192.0.2.20 port 46704 [preauth]
Invalid user sigmatest from 192.0.2.20 port 46718
Connection closed by invalid user sigmatest 192.0.2.20 port 46718 [preauth]
error: maximum authentication attempts exceeded for root from 192.0.2.20 port 46720 ssh2 [preauth]
Disconnecting authenticating user root 192.0.2.20 port 46720: Too many authentication failures [preauth]
```

## Detection

`sigma convert -t loki -p pipelines/lab.yml rules/linux/ssh_failed_key_signin.yml`:

```
{unit=`ssh.service`} |~ `(?i)Connection\ closed\ by\ authenticating\ user|Disconnected\ from\ authenticating\ user|Connection\ closed\ by\ invalid\ user|Disconnected\ from\ invalid\ user|Too\ many\ authentication\ failures`
```

It returned one line for each of the three attempts. The `Invalid user` and
`maximum authentication attempts` lines are left out so each connection counts
once. Over the 30 days before the test it matched 12 lines, all from the
ThinkPad: auth-method checks with a made-up user and three wrong-key sign-ins
on pve during setup. It does not match the 23 `Connection closed by <address>`
lines of the past week, which are connections closed before any sign-in was
attempted (for example port scans).

## Gaps

- No threshold: one typo raises the same hit as a brute force run. Covered
  since 2026-12-17 by [the burst rule](ssh-failed-signin-burst.md), which
  counts these hits per source address.
- Added 2026-12-17: OpenSSH 9.8 and later refuse connections from an address
  that keeps failing and log `drop connection ... penalty: failed
  authentication`; the rule now matches those too (see the burst write-up).
- Connections closed before any sign-in attempt are deliberately not covered.
- Hosts whose journal isn't in Loki aren't covered; today that's none.

## Fix

- Done: correlation rule, 5 hits from one address in 10 minutes.
- `src_ip` is parsed at query time by `pipelines/lab.yml`; parsing it in Alloy
  would also make it usable in dashboards.
