# CloudTrail detections for the lab AWS account

**Rules:** [rules/cloud/aws/](../rules/cloud/aws/), 12 Sigma rules and one
`event_count` correlation. Each one names the Wazuh rule (100531–100543 in
homelab-iac's `aws_rules.xml`) that does the same job on the lab's manager.

## Objective

Catch what an attacker with stolen AWS credentials does first, from the
account's CloudTrail: blind the logging, make a way back in, open the network,
take secrets and data (ATT&CK T1685.002, T1136.003, T1098, T1098.001,
T1098.003, T1686.001, T1537, T1555.006, T1078.004).

## Attack steps

Stratus Red Team v2.39.0 ran 15 techniques against the lab's own account on
2026-12-21, driven by `purple/run.py` with `purple/plan-aws.yml`: warm up,
detonate, clean up, then check `stratus status` shows nothing left behind.
Two rounds plus one retest; results in `purple/results/2026-12-21-aws-*`.

## Evidence

CloudTrail recorded every technique; `aws cloudtrail lookup-events` showed
each event name. Round one still scored 0 detected, 9 logged only and 5 missed
(the console sign-in test could not run yet). The cause was in Wazuh, not
CloudTrail: its built-in rule 80202 only raises an alert for event names on a
fixed list (`etc/lists/amazon/aws-eventnames`, 347 names). Anything else falls
to rule 80200 at level 0 and is dropped. `DeleteTrail`, `PutEventSelectors`,
`DeleteFlowLogs` and `GetSecretValue` are not on the list; `StopLogging`,
`CreateUser` and `PutBucketPolicy` are, but only at level 3, so they counted as
logged only.

## Detection

Wazuh rules 100530–100543 went onto the manager before round two: a level-3
base for every CloudTrail write, then one rule per behaviour below. Round two
detected 14 of 15. The console sign-in test was refused in that round (Wazuh
rule 80254, level 5); rules 100542/100543 for IAM-user sign-ins were added and
a retest detected it at level 12.

| Sigma rule | Wazuh | Level | Catches |
| --- | --- | --- | --- |
| aws_cloudtrail_logging_tampered | 100531 | high | StopLogging, DeleteTrail, UpdateTrail, Put(Event\|Insight)Selectors |
| aws_vpc_flow_logs_or_log_group_deleted | 100532 | medium | DeleteFlowLogs, DeleteLogGroup, DeleteLogStream |
| aws_s3_bucket_lifecycle_set | 100533 | medium | PutBucketLifecycle (expiring the trail's logs) |
| aws_iam_user_created | 100534 | medium | CreateUser |
| aws_iam_admin_policy_attached | 100535 | high | AdministratorAccess attached to a user, role or group |
| aws_iam_user_credentials_added | 100536 | high | CreateLoginProfile, UpdateLoginProfile, CreateAccessKey |
| aws_iam_role_trust_policy_changed | 100537 | high | UpdateAssumeRolePolicy |
| aws_ec2_security_group_open_to_internet | 100538 | medium | AuthorizeSecurityGroupIngress for 0.0.0.0/0 or ::/0 |
| aws_s3_bucket_policy_changed | 100539 | medium | PutBucketPolicy |
| aws_secret_value_read | 100540 | informational | GetSecretValue, GetParameter(s), GetParametersByPath |
| aws_secret_read_burst | 100541 | high | 5+ of those by one identity in 5 minutes |
| aws_iam_user_console_signin | 100542 | medium | ConsoleLogin by an IAM user |
| aws_iam_user_console_signin_without_mfa | 100543 | high | the same, successful, with MFAUsed No |

The account has no IAM users (people sign in through IAM Identity Center and
the SIEM uses IAM Roles Anywhere), which is why any IAM user, key or console
sign-in is worth an alert here.

To check the Sigma versions say the same thing as the Wazuh rules, each one
was run over the 725 CloudTrail alerts Wazuh stored in the 30 days before
2026-12-21 (a small matcher for these field and list selections; the Sigma
backends have no Wazuh target):

- Every rule matched the attack events of its technique (Stratus's own calls,
  not its Terraform setup), in round two and, where Wazuh had stored them,
  round one. The attack events no rule matched are Stratus undoing its own
  changes (`DeleteUser`, `DetachUserPolicy`, `DeleteBucketPolicy` and so on).
- The first version of the security-group rule failed that check, and the
  first replay didn't notice because it counted setup and attack together.
  Stratus's Terraform opens 443 through `ipPermissions`, but the attack opens
  SSH in the API's flat form, with `cidrIp` directly under
  `requestParameters`. The rule only looked in `ipPermissions`, so it caught
  the setup and missed the attack. It now checks both forms, and IPv6
  (`ipv6Ranges` … `::/0`). Wazuh rule 100538 matches the text anywhere in the
  event, so it caught both all along.
- The 259 alerts from other activity matched none of them: the Dec 18
  Prowler and ScoutSuite scans, the CloudFormation deploy and the hand clean-up
  after them (an old IAM user, its key and MFA device deleted, default
  security-group rules revoked), the SIEM's own IAM Roles Anywhere sessions,
  and AWS's own clean-up events.
- Stratus's bundled Terraform (user agent `Terraform/1.3.10`, no Stratus tag)
  also tripped the trail, log-group and secret rules while it set techniques
  up and tore them down. That is the attack tooling, not noise, but the
  runner only credits alerts whose user agent names Stratus.
- The secret-read burst counts per `userIdentity.arn`; one SSO session ran
  every test, so it peaked at 149 reads in 5 minutes during the round.

## Gaps

- CI checks these rules with `sigma check` only. There's no Sigma backend for
  Wazuh, so the XML in homelab-iac is kept in step by hand, and the Loki
  conversion skips `rules/cloud/` (CloudTrail goes to Wazuh, not Loki).
- The 30-day noise check covers what Wazuh stored. Before 2026-12-21 that was
  only event names on Wazuh's list, so writes outside it from earlier days
  weren't there to test.
- Ingress added through a prefix list (`prefixListIds`) isn't caught by the
  security-group rule: the list's contents aren't in the event. IPv6 `::/0`
  is caught since homelab-iac pull request #44.
- `AttachRolePolicy` for AdministratorAccess will also fire when IAM Identity
  Center provisions a permission set's role; none happened in the window.
- Read-only events (`readOnly` true) other than secret reads aren't
  alerted on, so discovery calls (`ListUsers`, `DescribeInstances`) are only
  logged.

## Fix

Rules 100530–100543 in homelab-iac pull request #43, applied 2026-12-21;
IPv6 ingress added to 100538 in #44. The next AWS round should add an IPv6
ingress test and a role-assumption test from another account.
