# File formats

All files are JSON and carry a `schema` field. Generated files are ignored by
git (see `.gitignore`); they describe your network, so treat them as
confidential.

---

## `approved.json` (`sg-tightener.approved/v2`)

Written by `analyse`, extended by `sg_diagnose`, read by `plan`.

```json
{
  "schema": "sg-tightener.approved/v2",
  "region": "eu-west-1",
  "days": 90,
  "generated_at": "2026-11-17T09:00:00+00:00",
  "source": "cloudwatch",
  "flow_log_check": {
    "verified": true,
    "fields": ["version", "account-id", "...", "pkt-srcaddr"],
    "warnings": [],
    "resources": ["vpc-0def5678"]
  },
  "ips": ["10.4.1.10", "10.4.1.11", "10.9.7.3"],
  "flows": [
    { "src": "10.4.1.10", "dst": "10.4.2.20", "dstport": 5432, "protocol": "6" },
    { "src": "10.4.1.11", "dst": "10.4.2.20", "dstport": 5432, "protocol": "6" },
    { "src": "10.9.7.3",  "dst": "10.4.3.30", "dstport": 443,  "protocol": "6" }
  ]
}
```

| Field | Meaning |
|---|---|
| `days` | The days of flow logs asked for (`--days`), or the whole days the CloudWatch log group could hold when its retention or creation date makes that fewer (`flow_log_check.warnings` then says so). In a file from `sg_review approved`: the days of flow logs read |
| `flow_log_check.resources` | The VPCs, subnets or interfaces the analysed flow logs capture. `plan` will not touch a group outside them. A flow log that delivers Parquet is left out, and `[]` when only such flow logs were found: every group is held back. `null` when the flow logs could not be found (for example delivered from another account): then `plan` refuses, because it cannot tell which groups to hold back, unless given `--no-coverage-check`, which plans groups without knowing it and records `coverage_checked: false` in the plan |
| `flow_log_check.cut_hours` | Only in a file from `sg_review approved`, when some of its hours hold more rows than a query returns and only the busiest were kept: how many hours. Sources can be missing, so `plan` refuses unless given `--no-coverage-check`, and `asset-plan` refuses |
| `flow_log_check.failed_hours` | Only in a file from `sg_review approved`, when some hours between the first and the last read failed to read: how many. The same two commands refuse it, until `sg_review read` has read them |
| `interfaces_logged` | The interfaces that wrote any flow-log record in the window, `NODATA` and rejected traffic included: from the log group's stream of each interface, or the lines of an S3 bucket. `plan` holds back a group when none of its attached interfaces is listed. Absent when `analyse` could not tell (`flow_log_check.warnings` says why for a log group; an S3 format without `interface-id` gives no warning), in a file from `sg_review approved`, and in files from before it was recorded: no group is then held back for it |
| `records_lost` | Only when AWS lost flow-log records in the window (log status `SKIPDATA`): for each such interface, the share of the window, 0 to 1, that those intervals cover. Intervals that overlap count once. When a log group holds less than the days asked for, it is the share of what it can hold; for a bucket it is always of the days asked for, so it is too low when the bucket holds fewer, and too high when older objects were copied into it in that time. A line whose times cannot be read is left out, and `flow_log_check.warnings` says how many. `plan` and `asset-plan` hold back a group on an interface with 0.01 (1%) or more. To plan it anyway, take that interface out of this list. Absent when nothing was lost, when `analyse` could not tell (`flow_log_check.warnings` then says so: the log format must have `interface-id`, `log-status`, `start` and `end`, and for a log group a destination address and port), in a file from `sg_review approved`, and in files from before it was recorded: no group is then held back for it |
| `unread_objects` | Only when `analyse` ran with `--allow-unreadable` and went on without some S3 objects: their keys. The evidence in them is missing from `ips` and `flows` |
| `ips` | Every observed source address, IPv4 then IPv6 (the `src` values of `flows`, plus anything added by hand or by `sg_diagnose`) |
| `flows` | One entry per distinct accepted ingress (source, destination address, destination port, protocol, logging interface). `dst` prefers `pkt-dstaddr`; `protocol` is the IANA number (`"6"` TCP, `"17"` UDP); `interface` is the `interface-id` that logged it, which ties the flow to one interface even where VPCs reuse addresses. Any of `dst`, `dstport`, `protocol`, `interface` is `null` when the record had none. In a file from `sg_review approved`, which does not know the port used from 32768 up, such a flow has `dstport` 32768 and `dstport_to` 65535: it counts for every rule that admits one of those ports |

`plan` maps each `dst` to the network interface that owns it
(`DescribeNetworkInterfaces`, including delegated `/28` prefixes) and gives a
group's rule only the sources that reached an interface carrying that group,
on a protocol and port the rule admits. Evidence that cannot be tied to an
interface is kept on **every** group whose rule admits it (the older per-rule
behaviour) and listed in the plan, so a replaced interface never costs access:

* a `dst` that no interface in the region owns now (deleted or replaced, such
  as a Fargate task or an autoscaled instance, or in another account), or a
  flow whose `interface` is not in the region now (deleted, or another
  account's), even when an interface here holds the address, or a `dst` an
  interface here owns that carries no security group and is not a gateway's:
  see `unattributed_destinations`;
* an address in `ips` that no flow mentions: see `sources_without_flows`.

You may still add addresses to `ips` by hand, for example a known DR host that
was idle during the window; with no flow it is kept on every rule that admits
it. `plan` ignores public addresses.

**Older files.** An `approved.json` with no `flows` (`sg-tightener.approved/v1`,
from an earlier version, or from `analyse` against a log format with no
destination address or port) still plans, per rule: every observed source
inside a rule is granted to every group carrying that rule, and `plan` prints a
warning saying so. Re-run `analyse` for a per-group plan.

---

## `plan.json` (`sg-tightener.plan/v1`)

Written by `plan` and `sg_compact plan`, read by `apply`.

```json
{
  "schema": "sg-tightener.plan/v1",
  "generated_at": "2026-11-17T09:05:00+00:00",
  "region": "eu-west-1",
  "max_rules": 60,
  "tolerance": 0.3,
  "prefix_threshold": 24,
  "snapshot_hash": "9f2c…",
  "groups": [
    {
      "group_id": "sg-0abc1234",
      "group_name": "app-db",
      "vpc_id": "vpc-0def5678",
      "current_rule_count": 7,
      "budget": 55,
      "port_merge_flagged": false,
      "revoke": [
        { "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
          "IpRanges": [{ "CidrIp": "10.4.0.0/16" }] }
      ],
      "restore": [ … the revoked rules with their descriptions … ],
      "removed_without_evidence": [],
      "authorise": [
        { "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
          "IpRanges": [
            { "CidrIp": "10.4.1.10/31", "Description": "sg-tightener evidence-based" }
          ] }
      ]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `snapshot_hash` | SHA-256 of every group's rules in the region when the plan was made. `apply` refuses if it no longer matches. Do not edit |
| `min_prefix` | Only when `plan --min-prefix` set a floor below 32: the narrowest IPv4 replacement written |
| `budget` | Rules available for replacements: `max_rules` minus the rules being kept |
| `revoke` / `authorise` | Passed unchanged to `RevokeSecurityGroupIngress` / `AuthorizeSecurityGroupIngress` |
| `region` | Where the plan was built. `apply` runs there and refuses a different `--region` |
| `restore` | What `revert` puts back: the revoked rules with their original descriptions |
| `removed_without_evidence` | Eligible rules with no observed traffic: revoked, nothing authorised in their place |
| `port_merge_flagged` | Several eligible port ranges on the same protocol could be merged |
| `ports_kept` | Only when narrowing ports as well as sources would have taken the group past its `budget`: why its replacements keep their rules' protocols and ports |
| `records_lost` | Only when AWS lost flow-log records of one of the group's interfaces, in less than 1% of the window: the largest share, 0 to 1. A rule used only then looks unused. An asset plan (`sg_db.py asset-plan`) has the same key for its asset, whatever the share: from 1% it keeps the rules it has. A request made from either plan says it in its reason |
| `attribution` | `per-group` (built from `flows`) or `per-rule` (an `approved.json` without them) |
| `unattributed_destinations` | Per-group plans only: destinations that matched no network interface, whose logging interface is not in the region now (deleted, or another account's), or whose interface carries no security group and is not a gateway's; their sources were kept per rule |
| `logged_by_missing_interface` | Per-group plans only: the `unattributed_destinations` that an interface in the region holds now, while their flows were logged by one that is not there (deleted, or another account's). The traffic may have gone to an earlier holder of the address. An asset plan (`sg_db.py asset-plan`) has the same key, for the asset's own addresses |
| `unread_objects` | The `unread_objects` of the `approved.json` the plan was built from, `[]` when it had none (an `sg_compact` plan has no such key). `plan` and `apply` warn when it is not empty: a source seen only in those objects looks unused. An asset plan (`sg_db.py asset-plan`) and the request made from it have the same key; a request made from a plan (`sg_db.py propose`) has their number in its reason |
| `sources_without_flows` | Per-group plans only: addresses in `ips` with no flow; kept per rule |
| `ambiguous_destinations` | Per-group plans only: destinations several VPCs use, from flows with no `interface`; their sources were kept per rule |
| `sender_side_records_ignored` | Per-group plans only: flows logged by an interface that does not own the destination (the sending side's copy); not evidence for any group |
| `coverage_checked` | `true` when groups outside the analysed flow logs' coverage were held back; `false` when `plan --no-coverage-check` planned without knowing that coverage, or from a list with hours cut at the row limit or that failed to read. Absent in plans written before it was recorded |
| `gateway_hop_records_ignored` | Per-group plans only: flows to a gateway's interface in the region, which carries no security group (`InterfaceType` `transit_gateway`, `nat_gateway` (or the SDK model's `natGateway`), `gateway_load_balancer` or `gateway_load_balancer_endpoint`). No group's rule decided them, so they are not evidence for any group. A flow to any other interface with no group is counted under `unattributed_destinations` |
| `skipped_groups` | Groups with eligible rules that were deliberately not planned, each with a `reason`: outside the analysed flow logs' coverage, on a Network Load Balancer behind a PrivateLink endpoint service (see how-it-works, PrivateLink), on no network interface, only on interfaces attached to nothing that saw no traffic, only on interfaces that wrote no flow-log record at all (stopped instances), on an interface of which AWS lost records in 1% of the window or more, or reached only by replies to its own connections and approved scanners (`plan --scanner`) |

`sg_compact` plans also carry `tool`, `region` and `ratio`.

You may delete whole entries from `groups` to leave those groups untouched.
Editing `revoke` or `authorise` is possible but bypasses the algorithm; review
carefully.

---

## Manifests (`sg-tightener.manifest/v1`)

Written by `apply` (`manifest-<ts>.json`) and `sg_compact apply`
(`sg_compact-manifest-<ts>.json`), read by `revert`.

```json
{
  "schema": "sg-tightener.manifest/v1",
  "applied_at": "2026-11-17T10:00:00+00:00",
  "region": "eu-west-1",
  "complete": true,
  "groups": [
    { "group_id": "sg-0abc1234", "revoked": [ … ], "authorised": [ … ] }
  ]
}
```

The manifest is rewritten before each AWS call, so a call is on disk before it
can take effect. When `apply` stops on an error, or is killed, `complete` is
`false` and `revert` undoes what was done (for example a revoke whose authorise
then failed). The last call listed may not have happened: a call that failed
stays listed, because an error does not prove it changed nothing, and `revert`
skips a rule it finds already put back or already gone.

`sg_extend` writes `sg_extend-manifest-<ts>.json` (`sg-extend.manifest/v1`) listing the rules it added
per group. It is a record for the next tightening cycle, not an input to
`revert`: to undo a break-glass change, revoke those rules by hand.

### Integrity

Since 2.7.0 every plan (`plan.json`, `sg_compact` plans) and manifest ends
with an `integrity` block:

```json
"integrity": {
  "sha256": "9f2c…",
  "by": "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_SecOps_ab12/alice",
  "at": "2026-11-21T10:00:00+00:00",
  "hmac_sha256": "41d0…"
}
```

| Field | Meaning |
|---|---|
| `sha256` | SHA-256 of the file's JSON without this block, keys sorted, no spaces |
| `by` | The caller that wrote it (`sts get-caller-identity`); empty if that could not be read |
| `at` | When it was written |
| `hmac_sha256` | HMAC-SHA256 of the same bytes with the key in `SG_TIGHTENER_SIGNING_KEY`, present only when that variable was set |

`apply` checks the plan and `revert` the manifest before any AWS call. A
changed file is refused unless `--allow-modified` is given. The SHA-256 alone
catches accidental edits; anyone can recompute it. To catch deliberate ones,
keep the key in a secret store, set it in the environment of whoever plans
and applies, and an edited file then fails the HMAC. If the file has an HMAC
but the key is not set (or the other way round), the tool warns and checks the
SHA-256 only, so a revert during an incident is never blocked by a missing key.

---

## `viz-data.json` (`sg-tightener.viz/v1`)

Written by `sg_viz.py export`, changed only by `overlay`.

```json
{
  "schema": "sg-tightener.viz/v1",
  "region": "eu-west-1",
  "window": {"start": "...", "end": "...", "first_bucket": "...", "bucket_seconds": 3600, "buckets": 168},
  "flow_log_check": {"verified": true, "fields": ["..."], "warnings": []},
  "interfaces": [
    {"eni": "eni-0a1", "ips": ["10.4.1.20"], "prefixes": ["10.4.9.16/28"], "groups": ["sg-0db"],
     "vpc_id": "vpc-1", "subnet_id": "subnet-1", "type": "interface", "instance_id": "i-0abc",
     "description": ""}
  ],
  "groups": [{"group_id": "sg-0db", "name": "db", "vpc_id": "vpc-1", "rules": []}],
  "connections": [
    {"id": 0, "src": "10.4.1.10", "dst": "10.4.1.20", "port": 5432, "proto": "tcp",
     "eni": "eni-0a1", "groups": ["sg-0db"], "src_eni": "eni-0b2", "src_groups": ["sg-0app"],
     "accepted": {"records": 120, "packets": 9000, "bytes": 812000},
     "rejected": {"records": 0, "packets": 0, "bytes": 0},
     "status": "accepted", "allowed_by": ["..."], "first_seen": "...", "last_seen": "...",
     "plan_impact": "blocked"}
  ],
  "flow_columns": ["connection", "bucket", "action", "records", "packets", "bytes"],
  "flows": [[0, 5, "A", 3, 210, 18000]],
  "plan": null
}
```

| Field | Meaning |
|---|---|
| `connections[].eni` / `groups` | The destination interface and its groups; `null` / `[]` when the address could not be tied to one interface |
| `connections[].src_eni` / `src_groups` | The source's own interface and groups (in the destination's VPC when it has several), used to match security-group reference rules |
| `connections[].status` | `accepted`, `rejected` or `mixed` |
| `connections[].plan_impact` | With a plan: `blocked` (the plan would stop it), `kept` (still allowed, see `allowed_after_plan`), or `null` |
| `interfaces[].prefixes` | Delegated IPv4 prefixes (EKS pods), matched like the interface's own addresses |
| `flows` | Timeline rows, one per connection, bucket and action (`A` accepted, `R` rejected), columns as `flow_columns` |
| `plan` | With a plan: its name, counts of blocked and kept connections, warnings, and each group's revokes and authorises |

The interface key is part of a connection: the same source, destination and
port seen on two interfaces (overlapping VPCs) are two connections.

## Extracted rules (`sg-tightener.extracted-rules/v1`)

Written by **Download the rules (JSON)** in the Security Group Review's Extract rule window.
It holds what the window proposed, for review or for your own tooling. Nothing in it has been
applied.

```json
{
  "schema": "sg-tightener.extracted-rules/v1",
  "account": "123456789012",
  "generated_at": "2026-11-21T07:40:00.000Z",
  "scope": "All 81 refused sources listed for the last 3 months",
  "rules": [{
    "region": "eu-west-1", "vpc": "vpc-0demo",
    "group_id": "sg-0bat0000000000005", "group_name": "batch-workers",
    "protocol": "tcp", "port": 9092,
    "port_class": {"cls": "messaging", "name": "Messaging and streaming", "svc": "Kafka, MSK", "risky": false},
    "assets": [{"eni": "eni-0bat1", "kind": "EC2 instance", "addresses": ["10.20.6.50"],
                "public": null, "subnet": "subnet-0a11", "refused_flows": 4896}],
    "ranges": [{"cidr": "10.200.4.30/32",
                "description": "sg_review 2026-11-21: Behind VPN Johannesburg DC - Kafka, MSK",
                "sources": ["10.200.4.30"]}],
    "sources": [{"address": "10.200.4.30", "kind": "datacentre", "name": "Behind VPN Johannesburg DC",
                 "source_type": "datacentre", "provider": null, "range": "10.200.0.0/16", "aws_service": null, "aws_region": null, "asn": null,
                 "owner": null, "country": null, "announced_block": null, "refused_flows": 4896,
                 "first_seen": 1793059200, "last_seen": 1795237200, "sweeping": false}]
  }],
  "not_extracted": [{"address": "10.200.9.9", "eni": "eni-0app1", "protocol": "tcp", "port": 22,
                     "reason": "Network ACL acl-0demo rule 90 refused it first: ..."}],
  "ip_permissions": [{"region": "eu-west-1", "group_id": "sg-0bat0000000000005",
                      "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 9092, "ToPort": 9092,
                                         "IpRanges": [{"CidrIp": "10.200.4.30/32", "Description": "..."}]}]}]
}
```

| Field | Meaning |
|---|---|
| `rules[]` | One per security group, protocol and port, with only the sources that were ticked |
| `rules[].port_class` | The port's class, its service, and whether the class is risky (remote admin, database, Windows and directory, containers) |
| `rules[].assets` | The interfaces that refused the sources, which the rule would apply to |
| `rules[].ranges` | The fewest CIDR blocks that hold exactly the ticked sources, each with its description and members |
| `rules[].sources` | Each ticked source and its attribution. `kind` is `internal`, `datacentre`, `aws`, `saas` or `internet`. `source_type` is the kind for the first three, else `cdn`, `security`, `saas`, `hosting`, `scanner`, `anon` or `other`; `provider` names the company when known. `range` is the named or published range it falls in. `asn`, `owner`, `country` and `announced_block` come from the AS number list. Times are Unix seconds |
| `not_extracted` | Sources a new security group rule would not let in, with the reason |
| `ip_permissions` | Per group, the `IpPermissions` for `aws ec2 authorize-security-group-ingress` (and `revoke-security-group-ingress` to undo) |

## Names file (`~/.sg-tightener/names.yaml`)

Read by `sg_review.py report`, `watch` and `org` (`--names FILE` for another path). YAML or, with a `.json` suffix,
JSON: a list of entries (or `{"names": [...]}`).

```yaml
- name: Acme payroll        # required
  type: partner             # optional, default partner
  ranges: [203.0.113.0/24, "2001:db8:acce::/48"]  # IPv4 or IPv6 CIDRs; ranges or asn (or both) required
  asn: [64500, AS64501]     # AS numbers, with or without "AS"
  note: SFTP drop           # optional, shown on the page
```

| Field | Meaning |
|---|---|
| `type` | `partner`, `saas`, `security` or `cdn` count as External: SaaS and partners; `hosting`, `scanner`, `anon` or `other` as External: other networks; `internal` and `datacentre` work like `--internal` and `--onprem` and take ranges only |
| `ranges` | Matched narrowest first with the account's own and the `--internal`/`--onprem` ranges, before AWS's published ranges |
| `asn` | Matched after AWS's published ranges and the Tor exit list, before the built-in provider list |

A source named by the file carries `source_type` (the `type`) and `provider` (the `name`) in the
extracted-rules JSON.


## `org.json` (`sg-tightener.review-org/v1`)

Written by `sg_review.py org` next to `index.html` and one `sg-review-<account>.html` per account.

```json
{
  "schema": "sg-tightener.review-org/v1",
  "generated_at": "2026-11-21T08:00:00Z",
  "accounts": 2, "failed": 1,
  "attention": {"critical": 3, "high": 2, "medium": 6},
  "rows": [
    {"account": "123456789012", "name": "payments", "status": "ok", "error": "",
     "page": "sg-review-123456789012.html", "refused": 41,
     "attention": {"critical": 3, "high": 2, "medium": 6, "low": 0, "info": 0},
     "verdicts": {"critical": 2, "high": 3, "medium": 8, "low": 4, "info": 25},
     "items": [{"sev": "high", "label": "Broken by a change", "title": "Stopped working after a rule change",
                "target": "tcp 8443 to app-servers (EC2 instance)", "reason": "...", "action": "...",
                "flows": 4275, "srcs": ["10.40.3.20", "10.40.3.21"]}]},
    {"account": "210987654321", "name": "locked", "status": "not read", "error": "AccessDenied ...", "items": []}
  ]
}
```

| Field | Meaning |
|---|---|
| `rows[].status` | `ok`, `not read` (the role could not be assumed, or slices failed and no part of its flow logs was ever read) or `no flow logs` |
| `rows[].attention` | **Needs attention** items per severity, in the range counted |
| `rows[].verdicts` | Every source's verdict per severity, refused and let in |
| `rows[].items` | The items, worst first: severity, verdict label, title, target, reason, action, flows, sources |
| `rows[].refused_rows` | The account's refused sources, flat (up to 200): `account`, `src`, `name`, `cat`, `type`, `flows`, `first`, `last` (in the range), `ports`, `dsts`, `sev`, `verdict`, `reason`, the busiest target (`region`, `eni`, `kind`, `dst`, `proto`, `port`, `port_class`, `risky`, `groups`), and `first_ever` (first seen in anything read, epoch seconds), `seen_before` (seen before the range began), `new` (first seen in the last 7 days after at least 14 days of flow logs without it), `v6`, `internal` (your VPCs or data centre) and `scan` (sweeping many ports or targets) |
| `refused` | Every account's `refused_rows`, worst verdict first |

`<account>.watch.json`, next to each read in `~/.sg-tightener/review`, records which items `watch`
posted and when: `{"sent": {"<item id>": <epoch seconds>}}`. In the read itself, chunks with
`"tail": true` were read by `watch` past the last full hour; they are replaced by the hourly read. Each
region's snapshot holds the VPCs' IPv6 blocks (`vpcs[].cidrs6`) and each interface's IPv6 addresses and
prefixes (`enis[].ipv6`, `enis[].prefixes6`); chunk rows hold IPv6 source addresses as they are read.

## The security group database

PostgreSQL (see [the database](database.md#where-it-is-kept)), schema `sgt`: tables `regions`, `groups`, `rules`
(`state` desired or synced, `direction` in or out, `proto`, `from_port`, `to_port`, `source`,
`description`) and `audit`. See [the database](database.md) for every column and the hash chain.
`sg_db.py log --json` writes the audit trail as a list of entries with `detail` parsed.

## Reports

`sg_ou_report.py` and `sg_transfer_audit.py` write an Excel workbook (summary
sheet ranked by severity, plus every finding, plus an `errors` sheet when
anything failed) and the same data as JSON. Every account requested has a
summary row with `scan_status` (`ok`, `incomplete`, `failed`); the JSON also
carries `complete` and `errors` (account, region, stage, error).
