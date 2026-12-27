# CLI reference

Every tool prints its own help with `--help`. Defaults below are taken from the
code. All tools use your normal AWS credential chain (`AWS_PROFILE`, SSO,
instance role, and so on), and every command that calls AWS takes `--profile`.

## SSO and profiles

AWS IAM Identity Center (SSO) works with every tool. Set up a profile once,
log in, and pass it:

```bash
aws configure sso --profile sec-prod          # once: start URL, region, account, permission set
aws sso login --profile sec-prod              # each working day (the session lasts 1-12 hours)
python sg_review.py read --regions eu-west-1 --profile sec-prod
python sg_tightener.py plan --region eu-west-1 --approved approved.json --profile sec-prod
```

`--profile P` is the same as `AWS_PROFILE=P` for that one run. When the SSO
session has expired, or the profile does not exist, the tool prints one line
with the fix instead of a traceback, and exits 1:

```text
ERROR AWS login needed: the SSO session has expired or was never started. Run: aws sso login --profile sec-prod
```

Permission sets: create one from [`iam-policy-read.json`](../iam-policy-read.json)
(as an inline policy) for everyone, and a second from
[`iam-policy-write.json`](../iam-policy-write.json) for change windows. See
[permissions](permissions.md).

Across an organisation (`sg_ou_report`, `sg_transfer_audit`, `sg_review org`):
log in with an SSO profile for the management (or delegated administrator)
account. The tools then assume `--role-name` in each member account. The
`AWSReservedSSO_...` roles SSO creates cannot be assumed by name from another
account, so keep `--role-name` pointing at `OrganizationAccountAccessRole` or,
better, a read-only role you deploy to every account (StackSets) whose trust
policy allows the management account's SSO role.

Flow-log source, used by `analyse`, `sg_diagnose` and `sg_extend`: give
**either** `--log-group` **or** `--s3-bucket` (with an optional `--s3-prefix`).

---

## `sg_store.py`

Where everything is kept: PostgreSQL ([the database](database.md#where-it-is-kept)).

```bash
python sg_store.py setup [--port 55432]   # PostgreSQL in Docker on 127.0.0.1, save how to reach it, create tables
python sg_store.py start                  # start it again (colima first, when Docker's engine is not running)
python sg_store.py migrate [--keep]       # copy an earlier version's sg.db, reads and state files, once
python sg_store.py status                 # where it is and what it holds
python sg_store.py prune                  # delete flow-log reads older than 12 months now
python sg_store.py backup [--dir D] [--keep 14]   # pg_dump to ~/.sg-tightener/backups/, checked, newest 14 kept
python sg_store.py restore FILE --yes     # put a backup back (replaces everything), then verify the audit trail
```

`SG_TIGHTENER_PG_DSN` names another PostgreSQL; `SG_TIGHTENER_PG_SCHEMA` another schema.
`SG_TIGHTENER_LOCK_WAIT` is how many seconds a read or an apply waits for another one on the same
account and region before it is refused (60; `0` waits without limit):
[concurrency](database.md#running-it).

---

## `sg_db.py`

The security group database: every group and rule, and an append-only, hash-chained audit trail.
Security groups are managed only through it; Terraform cannot manage them with this solution. See
[the database](database.md) and [moving out of Terraform](terraform.md).

```bash
python sg_db.py import    --regions eu-west-1,us-east-1 [--profile P]
python sg_db.py reconcile --regions eu-west-1 [--slack URL] [--no-cloudtrail]
python sg_db.py show      --region eu-west-1 [--group sg-…] [--account ID]
python sg_db.py diff      --region eu-west-1 [--group sg-…]
python sg_db.py add       --region R --group sg-… --proto tcp --port 443 --source 10.20.0.0/24 \
                          --reason "…" [--ticket CHG-1] [--direction in|out] [--description D]
python sg_db.py remove    --region R --group sg-… (--proto tcp --port 22 --source 0.0.0.0/0 | --all) --reason "…"
python sg_db.py exec      --reason "…" [--no-apply] -- aws ec2 revoke-security-group-ingress --region R --group-id sg-… ...
python sg_db.py apply     --region R [--group sg-…] [--yes] [--reason "…"] [--strategy room|bridge|remove-first]
                          # room (default): add while there is room, then swap; bridge: add every new rule
                          # first, refused for a group without the room; remove-first: remove, then add
python sg_db.py adopt     --region R [--group sg-…] --reason "…"
python sg_db.py create-group --region R --vpc vpc-… --name N --description D --reason "…"
python sg_db.py log       [--region R] [--group sg-…] [--since 7d] [--json]
python sg_db.py verify
python sg_db.py propose   --plan plan.json --reason "…" [--ticket T]
python sg_db.py requests  [--status pending|approved|applied|rejected|cancelled] [--json]
python sg_db.py approve   ID [--note "…"]
python sg_db.py reject    ID --note "…"
python sg_db.py cancel    ID
python sg_db.py approvals on|off --reason "…"
python sg_db.py approval-expiry [DAYS | off] --reason "…"   # how long an approval lasts; no limit by default
python sg_db.py mode      [show|surveillance|enforce] (--account ID | --all) --reason "…" [--anyway]
python sg_db.py check     --regions R [--ou-id OU | --org | --accounts IDS] [--assets] [--sample N]
python sg_db.py assets    --region R [--account ID] [--json]
python sg_db.py asset-plan --region R (--eni eni-… | --instance i-…) --approved approved.json [--max-rules N] [--out asset-plan.json]
python sg_db.py asset-propose --plan asset-plan.json --reason "…" [--ticket T]
python sg_db.py asset-apply ID [--yes]
python sg_db.py asset-revert --region R --eni eni-… --reason "…"
python sg_db.py asset-log (--eni eni-… | --instance i-…) [--json]
```

Every account starts in **surveillance** mode: everything is reported and proposed, nothing is
applied. `mode enforce --account ID` (after a passing `check`) lets approved changes be applied there
([modes](database.md#surveillance-and-enforce-modes), [assets](database.md#assets-an-audit-trail-per-network-interface-and-a-group-of-its-own)).

`import` and `reconcile` also take `--ou-id OU`, `--org` or `--accounts IDS`, with `--role-name`
(default `OrganizationAccountAccessRole`) and `--external-id`; `show`, `diff`, `apply`, `exec` and
`create-group` take `--account ID`. With two-person approval on (the default), `add`, `remove`,
`exec` and `adopt` record a change request that a different person approves before `apply`
([change requests](database.md#change-requests-and-two-person-approval)).

| Flag | Default | Meaning |
|---|---|---|
| `--db` | `$SG_TIGHTENER_DB` (a PostgreSQL address or a location), else `sg_store.py setup`'s database | The database (before the command) |
| `--reason`, `--ticket` | | Why, kept in the audit trail. `--reason` is required for `add`, `remove`, `exec`, `adopt` and `create-group` |
| `--source` | | A CIDR (IPv4 or IPv6), `pl-…`, `sg-…`, or `ACCOUNT/sg-…` for another account's group |
| `--proto`, `--port` | | `tcp`, `udp`, `icmp`, `all` or a number; `22`, `8000-8100` or `all` |

Exit codes: `reconcile` 1 when AWS changed outside the tool or the database has changes not applied;
`diff` 1 when there is something to apply; `verify` 1 when the audit trail is broken; `apply` and
`exec` 1 when a change failed; `reconcile` across accounts 2 when an account could not be read;
`approve`, `reject` and `cancel` exit with an error when the rule (a different person, a note) is not met;
`check` 1 when a call would be refused and 2 when an account could not be reached.

When an add fails part way through `apply` (throttling, a rule AWS rejects), the rest of that group's
removes are not tried, so no further rule in that group is taken away once one of its adds has failed;
they are listed as failed and run on the next `apply`. The group's other adds, and other groups, still go ahead.

`sg_tightener apply`/`revert`, `sg_compact apply`/`revert` and `sg_extend` record every change in the
database. `apply` refuses while AWS has changes not yet reviewed (`reconcile`) or the database has
changes not applied; `revert` and `sg_extend` go ahead and warn.

---

## `sg_console.py`

A local web console over the database. See [the console](console.md).

```bash
python sg_console.py serve [--port 8765] [--profile P] [--db FILE] [--role-name R] [--external-id X] [--data-dir D]
```

It listens on 127.0.0.1 at http://127.0.0.1:8765/ and needs no sign-in of its own. It acts as the AWS identity it runs as.

| Command | What it does |
|---|---|
| `serve` | Run the console in this terminal (Ctrl-C stops it) |
| `install` | Always running: start it at login and restart it if it stops (launchd on macOS, systemd on Linux) |
| `uninstall` | Stop running it in the background |
| `open` | Open the console in the browser |
| `doctor [--port 8765]` | Check everything the console needs (Python, packages, the data folder and disk space, the database, whether the console answers and its own health checks, Always running, the log's size) and print how to fix what is wrong. Works when the console does not start. Exit code 1 when something is wrong |
| `support [--out PATH]` | Write a support bundle zip: health, settings, the activity log, the end of `console.log`, versions. Tokens, keys and passwords are replaced by `***`. From the running console when it answers, else built here |

See [Troubleshooting and support](troubleshooting.md).

---

## `sg_tightener.py`

### `analyse`

Read accepted flows and write the observed source addresses.

| Flag | Default | Meaning |
|---|---|---|
| `--region` | required | AWS region |
| `--days` | `90` | How far back to read. A log group that keeps fewer days, or was created since, gives fewer: `approved.json` then records the days it can hold, with a warning. An S3 bucket's lifecycle rules are not checked |
| `--log-group` | | CloudWatch Logs group with VPC flow logs |
| `--s3-bucket` | | S3 bucket with VPC flow logs, as text (gzip or not). An object in the window that is not text fails the read once every object has been tried. A Parquet object fails it at once: only the console and `sg_review` read those, when the flow log uses Hive-compatible partitions and Athena is set up for its bucket and prefix ([flow-logs-s3.md](flow-logs-s3.md)). A flow log that delivers Parquet does not count as coverage, so `plan` leaves alone the groups no text flow log covers |
| `--s3-prefix` | | Prefix inside the bucket, e.g. `AWSLogs/123456789012/vpcflowlogs`. Every object whose key starts with it and that was written in the window is read, so it must match flow-log text only |
| `--allow-unreadable` | `0` | With `--s3-bucket`: go on when up to this many objects in the window cannot be read (access refused, a damaged gzip, bytes that are not text), where the default stops the read. Their keys are written to `unread_objects` in `approved.json`; `plan` copies them into the plan, `plan` and `apply` warn, and `sg_db.py propose` adds their number to the request's reason. A source seen only in an unread object looks unused, so its rule can be narrowed away: use it for an object that will never be readable, not to get past an access problem, and take it out of a scheduled run once that object has left the window. A Parquet object that is read always stops the read |
| `--out` | `approved.json` | Output file |

Fails if the flow-log configuration cannot support the analysis, or if no
source addresses were observed.

### `plan`

Build replacement rules. Reads AWS, writes nothing to it.

| Flag | Default | Meaning |
|---|---|---|
| `--region` | required | AWS region |
| `--approved` | required | The `approved.json` from `analyse` |
| `--max-rules` | `60` | Rules allowed per security group. When the observed sources do not fit, blocks are merged to grant the fewest unused addresses |
| `--tolerance` | `0.30` | Fraction of unused addresses allowed inside a replacement block. Also the finest result: spare rules never split a block below it |
| `--prefix-threshold` | `24` | Only rules wider than this prefix are eligible |
| `--min-prefix` | `32` | Narrowest IPv4 replacement to write, 1 to 32. `24` grants each source's `/24` rather than its `/32`, for clients whose addresses change (pods, autoscaled instances, VPN clients). Never past the rule replaced, and still within `--max-rules`; a rule it would give back whole is left as it is. Keep it at or narrower than `--prefix-threshold`, or use it on every later run: a wider replacement is eligible again and a plan without the floor narrows it. The default is no floor. IPv6 is never floored (it is kept by `/64` already). It shares the group's rule budget with IPv4, though, so on a tight `--max-rules` a floor can leave IPv6 fewer rules and so wider blocks; and an IPv6 rule that is its own replacement is likewise left as it is |
| `--scanner` | none | An approved scanner's private IPv4 range, such as `10.20.30.0/24`; repeat for more. A range outside the private blocks (`0.0.0.0/0`, a public range) is refused: only private sources count as evidence. A group whose only evidence is these scanners and replies to its own connections is held back (`skipped_groups`) rather than narrowed to them. Replies are held back with or without it |
| `--out` | `plan.json` | Output file |
| `--no-coverage-check` | off | Plan even when `approved.json` does not record which VPCs, subnets or interfaces its flow logs cover. Without it `plan` refuses, because groups no flow log saw would have their rules revoked with no evidence. Also needed for a list from `sg_review approved` with hours cut at the row limit or that failed to read, which can miss sources in use. The plan records `coverage_checked: false` |
| `--no-narrow-ports` | off | Narrow sources only: each replacement keeps the protocol and ports of the rule it replaces, as `plan` did before it narrowed ports |

Coverage is unknown when `analyse` could not describe the flow logs (no `ec2:DescribeFlowLogs`), found none
delivering to the destination (for example, logs delivered from another account), or wrote the file before 2.1.0.

IPv6 rules wider than a `/64` are planned too when they are unique local (`fc00::/7`) or inside one of
the region's VPC IPv6 blocks: each IPv6 source is kept as its `/64`. `::/0` and other public IPv6
ranges are left alone. See [How the replacement CIDRs are chosen](how-it-works.md#how-the-replacement-cidrs-are-chosen).

### `apply`

| Flag | Default | Meaning |
|---|---|---|
| `--plan` | required | The reviewed `plan.json` |
| `--region` | from the plan | Only for plans written before the region was recorded. If given for a newer plan it must match, or `apply` refuses |
| `--yes` | off | Skip the typed `yes` confirmation |
| `--allow-modified` | off | Apply a plan whose contents changed after `plan` wrote it (see below) |

`plan` signs `plan.json` and `apply` signs the manifest (see
[file formats](file-formats.md#integrity)). `apply` refuses a plan edited after
it was written, and `revert` a manifest edited after `apply` wrote it, unless
`--allow-modified` is given. Files written before 2.7.0 have no signature and
are used with a warning.

The region is read from the plan; `AWS_REGION` is ignored for plans that record one.
The manifest is rewritten before every AWS call, so it lists every change that
was made, also when `apply` fails or is killed right after one. Its last call
may not have happened; `revert` allows for that: a rule it finds already put
back, or already gone, is logged as a warning and is not a failure.
Writes `manifest-<YYYYMMDDTHHMMSSZ>.json` in the current directory.

### `revert`

| Flag | Default | Meaning |
|---|---|---|
| `--manifest` | required | A manifest from `apply` |
| `--yes` | off | Skip the typed `yes` confirmation |
| `--allow-modified` | off | Revert from a manifest whose contents changed after `apply` wrote it |

Region is read from the manifest.

---

## `sg_diagnose.py`

| Flag | Default | Meaning |
|---|---|---|
| `--region` | required | AWS region |
| `--hours` | `24` | Window of `REJECT` flows to read, in hours (minimum 1) |
| `--approved` | `approved.json` | File to record refused flows in, for the next plan |
| `--manifest` | | The manifest `apply` wrote: flows its revoked rules would have admitted are marked as caused by the tightening |
| `--log-group` / `--s3-bucket` / `--s3-prefix` | | Flow-log source (S3 as text only, see `analyse`) |
| `--apply` | off | Kept for compatibility; the commands to restore access are always printed |

Needs `${dstaddr}` and `${dstport}` in the log format. Exit codes: `0` nothing
refused, or refused and recorded; `1` refused and not recorded.

---

## `sg_extend.py`

| Flag | Default | Meaning |
|---|---|---|
| `--region` | required | AWS region |
| `--groups` | discover | Comma-separated `sg-…` ids. Omit to derive them from the rejected flows' destination interfaces |
| `--log-group` / `--s3-bucket` / `--s3-prefix` | | Flow-log source (S3 as text only, see `analyse`) |
| `--hours` | `24` | Window of `REJECT` flows to read |
| `--tolerance` | `0.30` | Fraction of unused addresses allowed inside a grouping block (same meaning and fitting as `plan`) |
| `--ports` | all | Destination ports or ranges to act on, e.g. `443,5432,8000-8100` |
| `--include-public` | off | Also add non-RFC 1918 sources |
| `--no-aws-summarise` | off | With `--include-public`, add AWS-service sources as `/32`s rather than their service range |
| `--max-groups` | `20` | Discovery mode: refuse runs touching more groups than this |
| `--description` | `sg-extend break-glass` | Description set on every added rule |
| `--max-rules` | `60` | Per-group budget; a group that would exceed it is skipped |
| `--yes` | off | Skip the typed `extend` confirmation |

Writes `sg_extend-manifest-<ts>.json`. Exits 1 if adding rules failed on any group.

---

## `sg_compact.py`

### `plan`

| Flag | Default | Meaning |
|---|---|---|
| `--region` | required | AWS region |
| `--ratio` | none | Unused fraction allowed in a widened block. Without it, only the report is printed |
| `--ratios` | `0.0,0.1,0.25,0.5,0.75,0.9` | Ratios to show in the sweep |
| `--max-rules` | `60` | Rule limit to report against |
| `--out` | `plan.json` | Output file (only written with `--ratio`) |

### `apply` / `revert`

Same flags as `sg_tightener.py apply` / `revert`. Region is read from the plan,
falling back to `AWS_REGION`. Writes `sg_compact-manifest-<ts>.json`.

---

## `sg_ou_report.py`

| Flag | Default | Meaning |
|---|---|---|
| `--regions` | required | Comma-separated regions |
| `--ou-id` | whole org | Scan only accounts under this OU (recursively) |
| `--accounts` | | Comma-separated account ids instead of Organizations discovery |
| `--role-name` | `OrganizationAccountAccessRole` | Role assumed in each account |
| `--out` | `report.xlsx` | Excel report |
| `--json` | `report.json` | JSON report |
| `--max-workers` | `16` | Parallel account/region scans |
| `--securityhub` | off | Also send each account's findings to its Security Hub (ASFF), and archive the ones no longer found, except in a region whose scan failed this run |
| `--securityhub-state` | `securityhub-state.json` | What was sent last time, used to archive |

Exit codes: `0` every account and region scanned, nothing CRITICAL; `1` a
CRITICAL finding; `2` the scan was incomplete (see `errors` in the JSON and
`scan_status` per account) and nothing CRITICAL was found.

Findings are security group and network ACL rules, plus PrivateLink: an endpoint
service any AWS account may connect to (`PrivateLink service`, CRITICAL when
connections are accepted without review, HIGH otherwise, LOW for named
principals accepted automatically) and a load balancer behind one that does not
filter PrivateLink traffic (`PrivateLink NLB`, MEDIUM). Security group findings
on an interface endpoint's groups are labelled `SG (PrivateLink endpoint)`. A
PrivateLink check the role may not make is listed in `errors` with
`"optional": true` and does not make the account incomplete.

Also reported:

- a global IPv6 range of `/32` or wider: HIGH on critical ports, MEDIUM
  otherwise (`::/0` is rated like `0.0.0.0/0`);
- `SG (default, in use)` (MEDIUM): a default security group with rules that
  interfaces still use (CIS AWS Foundations 5.4);
- `SG (cross-account reference)` (MEDIUM): a rule that trusts another
  account's security group;
- on every `0.0.0.0/0` and `::/0` finding (and public IPv4 `/16` or wider), a
  `note` saying whether it is reachable from the internet today: how many
  interfaces have a public address in a subnet routed to an internet gateway.
  Reachability is read with `ec2:DescribeNetworkInterfaces` and
  `ec2:DescribeRouteTables`; without them the note is missing and the error is
  optional.

---

## `sg_transfer_audit.py`

Same flags as `sg_ou_report.py`, with outputs defaulting to
`transfer_report.xlsx` and `transfer_report.json`. Exit codes as
`sg_ou_report.py`.

---

## `sg_viz.py`

Read-only. Writes one JSON file (`sg-tightener.viz/v1`) for drawing a region's
traffic: every connection (source, destination interface, port, protocol)
with accepted and rejected totals, the security-group rules that allow it,
and per-bucket counts for a timeline.

```bash
python sg_viz.py export  --region eu-west-1 --log-group vpc-flow-logs --days 7 \
                         [--bucket 3600] [--plan plan.json] [--out viz-data.json]
python sg_viz.py overlay --data viz-data.json --plan plan.json
```

| Flag | Default | Meaning |
|---|---|---|
| `--days` / `--hours` | 7 days | Window, ending now |
| `--bucket` | 1h up to 7 days, 6h up to 31, then 1 day | Seconds per timeline bucket |
| `--log-group` / `--s3-bucket` `--s3-prefix` | | Where the flow logs are (S3 as text only, see `analyse`) |
| `--plan` | | Mark every observed accepted connection the plan would stop (`plan_impact: blocked`) |

Large windows are split under the Logs Insights 10,000-row limit, as in `analyse`.

---

## `sg_review.py`

One account at a time, read-only. `read` calls AWS; `report`, `approved` and
`demo` work from what was read and make no AWS call. Everything read is kept
under `--data-dir` (default `~/.sg-tightener`): `review/<account>.json.gz`
(mode 0700 directory) and the address-naming lists in `ipintel/`.

```bash
python sg_review.py read     --regions eu-west-1,us-east-1 [--days 1] [--profile P] [--logs-profile P] [--yes]
python sg_review.py report   [--account ID] [--onprem "10.200.0.0/16 Johannesburg DC"] \
                             [--internal "10.40.0.0/16 Payments prod"] [--names FILE] [--offline] [--out FILE]
python sg_review.py approved --region eu-west-1 [--account ID] [--out approved.json]
python sg_review.py demo     [--offline] [--out sg-review-demo.html]
python sg_review.py names    [--out FILE]
python sg_review.py reach    ADDRESS [--account ID] [--json]
python sg_review.py forget   --account ID
python sg_review.py watch    --regions R [--slack URL] [--email-to A,B] [--min-severity high] [--repeat 24] \
                             [--max-cost 0.50] [--alerts refused|all] [--no-tail] [--logs-profile P] [--loop [--every 5]]
python sg_review.py org      --regions R [--ou-id OU] [--role-name OrganizationAccountAccessRole] [--days 1] \
                             [--accounts ID,ID] [--range 1w] [--out-dir sg-review-org] [--logs-profile P] [--yes]
python sg_review.py securityhub [--account ID] [--range 1w] [--profile P] [--out findings.json]
```

| Flag | Default | Meaning |
|---|---|---|
| `read --regions` | required | Regions to read. The account is the credentials' own |
| `read --days` | `1` | `1`, `7`, `30`, `90`, `180` or `365`. Only time not read before is read, or read before without outbound connections, when those are on. Start with `1`: it measures the bytes per second, and longer reads are estimated from it |
| `read --profile` | credential chain | AWS profile, for example an `aws sso login` one |
| `read --name` | account alias | Name shown in the report |
| `read --logs-profile`, `watch --logs-profile`, `org --logs-profile` | the account's own credentials | AWS profile in a CloudWatch monitoring account that the accounts read are linked to (CloudWatch cross-account observability, log groups shared). The Logs Insights queries run there and name each log group by its ARN; the security groups and flow-log settings are still read in each account. See [Reading through a monitoring account](permissions.md#reading-through-a-monitoring-account) |
| `read --egress` | off | Also read outbound connections, so the report can fit outbound rules and flag connections to Tor exits or scanners. Each read costs about twice as much. Stays on for that account, unless you answer no to the cost |
| `read --yes` | off | Skip the typed `yes` after the cost estimate |
| `report --account` | the only one read | Which account's read to report |
| `report --onprem` | | Data centre ranges to name, comma separated, each `CIDR name` (IPv4 or IPv6) |
| `report --internal` | | Your other accounts' ranges, named like `--onprem`, counted as internal |
| `report --names` | `~/.sg-tightener/names.yaml` if it exists | Names file (YAML or JSON): partners and other networks named by range or AS number. See [Your names file](security-group-review.md#your-names-file) |
| `watch --slack` / `--email-to` | `SG_REVIEW_SLACK_WEBHOOK` | Where new **Needs attention** items go; printed when neither is given. SMTP from `--smtp-host`, `--smtp-port` (587), `--email-from`, `SG_REVIEW_SMTP_USER`/`_PASSWORD`, `--smtp-plain` |
| `watch --min-severity` | `high` | Post items at or above `critical`, `high` or `medium` |
| `watch --repeat` | `24` | Hours before an item still open is posted again |
| `watch --max-cost` | `0.50` | Skip a read estimated above this many US$ |
| `watch --alerts` | `refused` | Post rejected-traffic items only, or `all` items. Each item says how many of its sources are new (never seen in the flow logs read before) |
| `watch --loop`, `--every` | off, `5` | Keep running, once every so many minutes |
| `watch --no-tail` | off | Read only to the last full hour: alerts up to 75 minutes late, about half the cost |
| `watch --ou-id`, `--org`, `--accounts` | | Watch every account in an OU or the organisation (a role assumed in each, `--role-name`, `--external-id`); an account out of reach is logged and the rest carry on |
| `org --ou-id` | whole organisation | Accounts in this OU and every OU under it |
| `org --role-name` | `OrganizationAccountAccessRole` | Role assumed in each account (`--external-id` if it needs one) |
| `org --days`, `--range` | `1`, `1w` | How far back to read; the range the roll-up counts |
| `org --out-dir` | `sg-review-org` | `index.html`, `org.json` and one page per account |
| `org --yes` | off | Skip the one typed `yes` after the combined cost |
| `watch --securityhub`, `org --securityhub` | off | Also send the findings to Security Hub in each account read |
| `securityhub --range` | `1w` | The range the findings come from (`24h`, `1w`, `1m`, `3m`, `6m`). Sends critical to low findings (Needs attention, rules opened wide, PrivateLink, exposure and hygiene) to Security Hub in their regions, as ASFF, and archives the ones sent before that are no longer found. Needs `securityhub:BatchImportFindings` |
| `securityhub --out` | | Write the ASFF JSON to this file instead of sending it |
| `report --offline` | off | Do not refresh the AWS, SaaS, Tor exit and AS-number lists (refreshed daily, weekly for AS numbers) |
| `report --out` | `sg-review-<account>.html` | The page: open it in any browser, offline. It describes your network: treat it as confidential |
| `approved --region` | required | The region whose approved.json to write (the page offers the same file per region) |
| `approved --out` | `approved.json` | Output file, for `sg_tightener.py plan --approved` |
| `demo --out` | `sg-review-demo.html` | The page for a made-up account; no AWS call |
| `names --out` | `~/.sg-tightener/names.yaml` | Check the names file and list what it names, or write an example one if there is none |
| `forget --account` | | Delete what was read for that account |
| `--data-dir` (before the command) | `~/.sg-tightener` | Where reads and the address-naming lists are kept |

What each flag does to the graphs, with example images: [Security Group Review](security-group-review.md).

Ctrl-C during `read` stops after the slices in flight and keeps what was read.
`read` exits 1 if not confirmed or when every slice failed, at least in part; 130 when stopped.

---

## Tests

```bash
./install.sh --dev
python -m pytest
```

Runs the whole suite offline (unit tests and moto integration tests). Exit code `0` on success.
