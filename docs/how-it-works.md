# How sg-tightener works

> **Why this exists.** Security groups written once and frozen in Terraform end up letting in whole
> corporate or data centre blocks (`10.0.0.0/8` is 16.7 million addresses) because nobody knows who
> really calls each service. With attackers working from any one compromised host inside the
> network, trusting a whole CIDR block is a high-risk strategy. sg-tightener treats every allowed
> IP address as risk: it takes security group sources out of static configuration and, from VPC flow
> log evidence, fits each group's limited rules to the fewest addresses that cover the real callers.
> See [The shift: IP addresses are risk, not configuration](../README.md#the-shift-ip-addresses-are-risk-not-configuration).

This page explains what each stage does, how the replacement CIDRs are chosen,
and which safety checks stand between a plan and your production network.

---

## The four stages

```
 VPC flow logs ──► analyse ──► approved.json ──► plan ──► plan.json ──► apply ──► manifest-<ts>.json
                                                    ▲                                   │
                                     live SG inventory                                  ▼
                                                                                      revert
```

### 1. `analyse`: what actually connected

`analyse` reads VPC flow logs for the last `--days` (default 90) from either a
CloudWatch Logs group (via Logs Insights) or an S3 bucket, keeps records whose
action is `ACCEPT`, and writes every distinct source IPv4 address to
`approved.json`. A log group that keeps fewer days than `--days`, or was
created since, cannot answer for the rest: `analyse` warns and records the
days the group can hold. Read that before trusting `removed_without_evidence`.

Before reading a single record it runs a **flow-log preflight**:
`ec2:DescribeFlowLogs` finds the flow logs that deliver to your log group or
bucket, and their configured log format decides which column is the source
address. That matters because:

* a custom format puts fields in a different order, and positional parsing
  with the wrong order silently reads the wrong column;
* the default format has no `pkt-srcaddr`, so traffic arriving through a
  transit gateway or NAT gateway is recorded under the intermediate interface,
  not the real client. When `pkt-srcaddr` is present it is preferred.

The preflight **aborts** on configurations that cannot answer the question
(REJECT-only capture, no `action` field, no source field, several different
formats feeding one destination) and **warns** on ones that can answer it
badly (no `pkt-srcaddr`, inactive logs, delivery errors). Without permission
to call `DescribeFlowLogs` it assumes the default format and says so. See
[flow-logs.md](flow-logs.md).

`analyse` refuses to write an empty `approved.json`: an empty list would turn
into "revoke everything".

### 2. `plan`: what the rules should become

`plan` reads `approved.json` and every security group in the region, then for
each group:

1. Picks out the **eligible** rules: IPv4 ingress, source strictly inside one
   RFC 1918 block, prefix shorter than `--prefix-threshold` (default `/24`);
   and IPv6 ingress wider than a `/64` that is unique local (`fc00::/7`) or
   inside one of the region's VPC IPv6 blocks (read with `DescribeVpcs`).
   Everything else counts as a fixed rule, `::/0` and public IPv6 ranges
   included, as `0.0.0.0/0` and public IPv4 ranges are.
2. Computes the group's **rule budget**: `--max-rules` (default 60) minus the
   fixed rules.
3. For **each eligible rule separately**, takes only the approved addresses
   that are private, fall **inside that rule's own CIDR**, and **reached an
   interface carrying this group on a protocol and port the rule admits**
   (destination addresses are mapped to groups with
   `DescribeNetworkInterfaces`), and collapses them
   into replacement CIDRs (see below). Any block that would grow past the
   original rule is clipped back to it. A replacement can therefore narrow a
   rule but never allow a source the rule did not already allow, and public
   addresses in `approved.json` can never reach a private rule.
4. Shares the budget across the group's rules: each rule with traffic gets at
   least one slot, and the rest go wherever they save the most: the split that
   grants the fewest never-observed addresses across the whole group (exact,
   not a rule of thumb).
5. Narrows the ports of each IPv4 replacement to the ports seen through the
   rule it replaces (see [Ports](#ports) below).
6. Writes a `revoke` list (the eligible rules, per protocol and port range), an
   `authorise` list (the replacement CIDRs on the ports seen),
   and `removed_without_evidence`: eligible rules with no observed traffic at
   all, which are revoked with no replacement. Check these carefully.

It also records a SHA-256 hash of every group's current rules
(`snapshot_hash`). Nothing is written to AWS.

#### Ports

A TCP or UDP rule's replacements get only the ports seen through it, merged
into ranges, inside the rule's own range. An all-traffic rule (protocol `-1`)
becomes one rule per protocol and range for the TCP and UDP ports seen. For
example, an all-traffic rule from `10.0.0.0/8` that only ever carried TCP 1433
and 1434 from `10.1.2.0/24` is replaced by TCP 1433-1434 from `10.1.2.0/24`,
where before it became all traffic from `10.1.2.0/24`. `plan
--no-narrow-ports` (`build_plan(narrow_ports=False)`) narrows sources only.

* A port from 32768 up keeps the whole range from 32768 to the top of the
  rule, for that protocol, as one range. Most such ports are replies, which a
  stateful security group admits whatever its rules say, but the port alone
  cannot tell a reply from a client of a service that really listens there
  (Windows dynamic RPC, 49152 up, the same range a Windows client's own port
  comes from), and a server the host called may still open new connections
  to its high ports (an ALB to ECS dynamic host ports, active FTP), so the
  range is kept rather than cut. Only high ports seen leaves the rule's ports
  as they are.
* An all-traffic rule stays all traffic, narrowed by source only, when ICMP or
  any other protocol was seen through it, or when a record has no protocol or
  port (an `approved/v1` file, or an address added to `ips` by hand).
* A rule keeps its ports when the ports seen need more than 8 ranges (the
  high range counts as one), or would cover the whole rule.
* Every replacement of a rule gets every port seen through that rule, from any
  of its sources, except the probes of approved scanners (`plan --scanner`):
  a scanner keeps its source, on the clients' ports. When that comes to more
  rules than the group's budget, and narrowing by source only would need
  fewer, the whole group is narrowed by source only and the plan says why
  under `ports_kept`.
* An all-traffic rule cut to TCP and UDP gets no ICMP: none was seen through
  it in the window, and the all-traffic rule would have admitted and logged
  any. `NARROWED_ICMP` in `sg_tightener.py` (empty by default) adds ICMP to
  every such replacement: `(("1", 3, 4),)` for Path MTU discovery's
  "fragmentation needed" (ICMPv6 Packet Too Big for an IPv6 source in
  Remediate). A TCP or UDP rule gets no ICMP: it never admitted any.
* IPv6 replacements keep their protocol and ports.

The console's **Remediate**, and `sg_db.py asset-plan` (which uses `plan`),
narrow ports the same way (one shared function, `narrow_ports`). Over the
group's rule limit, Remediate gives up ports one rule at a time instead, the
rule whose ports cost the group most rules first, until the group fits. Where
rules write the same ports, so no one of them saves a rule alone, the rest
go together, less any whose ports cost nothing.

The trade-off is the one source narrowing already makes: a client that uses
a port or protocol only rarely, and not inside the flow-log window, loses
access to it.

### 3. `apply`: make the change, carefully

`apply`:

1. Asks you to type `yes` (skip with `--yes`).
2. Re-reads every security group in the region and recomputes the hash. If
   **anything** changed since `plan`, it refuses: you are about to apply a plan
   to a network it was not made for.
3. For each group in turn: revoke the old rules, authorise the new ones.
4. On the first error it stops and prints the exact `revert` command. The
   partial manifest is already written: each call is recorded before it is made.
5. On success it writes `manifest-<UTC timestamp>.json`.

The region comes from `AWS_REGION` or `AWS_DEFAULT_REGION`, not from the plan,
so set it to the region you planned against.

### 4. `revert`: undo from the manifest

`revert` walks the manifest backwards: revoke what was authorised, re-authorise
what was revoked. Errors are logged per group and the walk continues, so one
missing rule does not stop the rest of the rollback. Manifests from
`sg_compact` use the same format and are reverted the same way.

---

## How the replacement CIDRs are chosen

The core function is `collapse_ips_to_cidrs(ips, max_rules, tolerance)` in
[`sg_tightener.py`](../sg_tightener.py). It works in two layers.

**Tolerance** is the fraction of addresses inside a candidate block that were
*never observed* and are still allowed. `0.0` means "only exact hosts";
`0.30` (the default) means a block may be up to 30% unused.

**Layer 1: widen each address.** For every observed address, start at `/32`
and widen one bit at a time while the block's unused fraction stays within the
tolerance. Stop at the RFC 1918 block the address belongs to; a `10.x` address
can never produce a block outside `10.0.0.0/8`. Adjacent and overlapping
results are merged. These blocks are the finest result sg-tightener produces:
the headroom tolerance buys (room for hosts not yet seen) is never given up to
use a spare rule.

**Layer 2: fit the budget exactly.** If there are more blocks than the budget
allows, sg-tightener picks the at most `--max-rules` CIDRs that cover every
layer-1 block while granting the **fewest addresses nobody was seen using**.
Only CIDRs that are the smallest block around some of the layer-1 blocks can
be in the best answer, so it is found exactly over the binary tree of those
blocks (each block's best cover with *k* rules follows from its two halves),
in milliseconds for thousands of addresses. Blocks in different RFC 1918
ranges are never merged; the budget is shared between the ranges the same
exact way, and public addresses are kept as they are. A warning says how many
blocks were merged into how many rules; a higher rules-per-group quota from
AWS Support keeps more precision.

Before 2.3.0, layer 2 raised the tolerance in 0.05 steps and then merged
neighbouring pairs; on clustered traffic that granted 25 to 60% more unused
addresses, often left rule slots empty, and took 28 seconds for 2,000
addresses where the exact cover takes a fraction of one.

**A floor on the width (optional).** `plan --min-prefix N` widens every layer-1
block narrower than a `/N` to its `/N` before layer 2 runs: with
`--min-prefix 24`, three clients in `10.1.2.0/24` give that `/24`, not three
`/32`s that break when a pod or an autoscaled instance comes back with a new
address. The floor never takes a replacement past the rule it replaces (a
`/26` rule stays that `/26`), the blocks still share the rule budget (so a
tight budget can merge them into something wider, as it can without a floor,
and may then pick different blocks than a plan with no floor would), and two
neighbouring `/24`s are written as their `/23`, the same addresses in one
rule. A rule the floor gives back whole is left out of the plan: it stays as
it is, description included, rather than being revoked and written again.
A floor wider than `--prefix-threshold` (`--min-prefix 16` with the default
`/24` cut-off) writes rules a later `plan` still finds eligible: run later
plans with the same floor, or they narrow those rules to what was seen.
IPv6 is never floored, but it shares the group's rule budget with IPv4, so
on a tight budget a floor can leave IPv6 fewer rules and wider blocks.
Without the option nothing changes. It is a `plan` option only: the
console's suggestions and `sg_extend` do not use it.

Example with the default tolerance:

| Observed | Result |
|---|---|
| `10.4.1.10`, `10.4.1.11` | `10.4.1.10/31` (2 of 2 used) |
| `10.4.1.0` to `10.4.1.200` (201 hosts) | `10.4.1.0/24` (201 of 256 used, 21% unused) |
| `10.4.1.10`, `10.9.7.3` | two `/32`s, far apart |

**IPv6** (`collapse_ipv6_to_cidrs`, and the per-rule cover in `plan`) works the
same way in units of **/64 subnets**: each IPv6 source is kept as its `/64`,
because a client's own address changes inside its `/64` every day or so
(temporary addresses, RFC 8981) and a `/128` rule would break it. Layer 1 widens
a `/64` while the share of `/64`s never seen stays within the tolerance; layer 2
is the same exact cover, run over 64-bit numbers. Sources in different `/32`s
(different networks' allocations) are never merged, and a replacement never
leaves the rule it replaces.

| Observed | Result |
|---|---|
| `fd00:1:2:3::5`, `fd00:1:2:3::9` | `fd00:1:2:3::/64` |
| `fd00:1:2:3::5`, `fd00:1:2:4::1` | two `/64`s (or `fd00:1:2::/61` when over budget) |

---

## The other tools

### `sg_diagnose.py`: what did we break?

Reads the last `--hours` of flow logs for `REJECT` records from private
(RFC 1918) sources and judges each one the way AWS did: against the groups on
the interface it tried to reach, on its own protocol and port. A source that
some other group still allows is reported where it was refused. Rejects those
groups do admit (a network ACL, or return traffic) are counted, not listed.
With `--manifest` (the file `apply` wrote), flows a revoked rule would have
admitted are marked **caused by tightening**.

It changes nothing in AWS. For each set of groups it prints the `sg_extend`
command that restores access now (and, with `--manifest`, the `revert`), and
can record the flows in `approved.json` so the next plan keeps them. Recording
alone does not restore access: `plan` only narrows broad rules that still
exist, and the apply removed them. Exit code 1 means it found refused sources
and you chose not to record them, which makes it usable as a pipeline check.

### `sg_extend.py`: break-glass during an incident

When a DR failover or a supplier's IP change is being blocked *now*, the
analyse/plan/apply loop is too slow. `sg_extend` reads recent `REJECT` flows and
**only adds** ingress rules; it never revokes. Its design:

* **Group discovery.** Without `--groups`, it finds the network interface that
  received each rejected flow and the security groups attached to it. Each
  group only receives rules for flows that hit its own interfaces, AWS-service
  ranges included. When the log format has `${interface-id}` (the default and
  recommended formats do), the logging interface decides, which stays exact
  where VPCs reuse addresses; records logged by the sending side are ignored,
  and so are records logged by an interface that is not in the region now.
  Without it, the address is looked up in the region (EKS delegated prefixes
  included), and an address used in more than one VPC is skipped with a
  warning. `--max-groups` (default 20) refuses runs that would touch more.
* **Per-port rules.** Sources are grouped per protocol and destination port, so
  a rule only opens the port that was actually rejected. `--ports` narrows it
  further.
* **Private by default.** Public sources are ignored unless you pass
  `--include-public`. When you do, sources inside an AWS-published service
  range (from `ip-ranges.amazonaws.com`, cached for 7 days) are summarised into
  that service's range with a labelled description, instead of `/32`s that go
  stale when AWS rotates addresses. The catch-all `AMAZON` range is never used.
* **Budget aware.** Grouping uses `--tolerance` and the same exact fitting as
  `plan` (see above);
  CIDRs already covered by an existing rule are skipped; a group that would
  exceed `--max-rules` is skipped with a warning.
* **Manifest.** Every run writes `sg_extend-manifest-<ts>.json` listing exactly
  what it added, so the next tightening cycle can fold it in. It is rewritten
  after every group, so it survives a crash part way (`complete` stays
  `false`). Unknown `--groups` ids are reported before the confirmation
  prompt and recorded as `NOT_FOUND`; the run exits 1 if any group failed.

### `sg_compact.py`: get back under the limit

After a few `sg_extend` runs a group can sit at or near 60 rules. `sg_compact`
merges existing RFC 1918 CIDRs into wider ones without reading flow logs. Every
widened block is a superset of what it replaces, so nobody loses access. Run
`plan` without `--ratio` to see which groups are fullest and what each ratio
would reclaim, then pick one. Its plans and manifests share the `sg_tightener`
formats, staleness check and `revert`.

### `sg_ou_report.py`: where to start

Walks an AWS Organization (or a list of accounts), assumes a role in each, scans
every requested region in parallel, and writes an Excel and JSON report of
permissive rules. Severity:

| Rule source | Security group | Network ACL |
|---|---|---|
| `0.0.0.0/0` on 22, 3389, 3306, 5432, 1433, 27017, 6379, 9200, 9300 or 11211 | CRITICAL | HIGH |
| `0.0.0.0/0` on any other port | HIGH | HIGH |
| RFC 1918, `/16` or wider | HIGH | MEDIUM |
| RFC 1918, `/17` to `/20` | MEDIUM | LOW |
| RFC 1918, `/21` to `/23` | LOW | not reported |

`::/0` counts as `0.0.0.0/0`, and so does a public IPv4 range of `/16` or wider
(`0.0.0.0/1`, `41.0.0.0/8`). Accounts are ranked by a weighted score so that
one CRITICAL outranks any number of LOWs. Every account gets a row with a
`scan_status`: `ok`, `incomplete` (part of a region's scan failed) or
`failed` (the role could not be assumed); an account that was not scanned is
never shown as clean. Exit code 1 when any CRITICAL is found, else 2 when the
scan was incomplete.

### `sg_transfer_audit.py`: SFTP servers open to the world

Transfer Family servers fall outside everything above, because the other tools
deliberately leave `0.0.0.0/0` alone. This audit classifies each server:

| Server | Severity |
|---|---|
| `EndpointType = PUBLIC` (no security group exists to restrict it) | CRITICAL |
| `VPC` endpoint with an Elastic IP, security group open to `0.0.0.0/0` on an enabled protocol port | CRITICAL |
| `VPC` / `VPC_ENDPOINT` without an Elastic IP, open to `0.0.0.0/0` | HIGH |
| Security groups could not be resolved or described | MEDIUM |
| Restricted to specific sources | LOW |

The fix for a VPC endpoint is to replace the `0.0.0.0/0` rule with your
partners' CIDRs or `/32` addresses; for a PUBLIC endpoint it is migrating to a
VPC endpoint. Exit code 1 when any CRITICAL is found.

---

### `sg_viz.py`: who talks to what, and what a plan would cut off

Read-only. Exports a region's traffic over a window as one JSON file
(`viz-data.json`) for any viewer or report to draw: every connection (source,
destination interface, port, protocol) with accepted and rejected totals, a
per-bucket timeline, and the security-group rules that allow it.

* **Interface-exact.** Destinations resolve by the flow's `interface-id`, or
  by address when the record has none, including delegated prefixes (EKS
  pods), so overlapping VPCs become separate connections. An address used in
  several VPCs with no interface id is shown without one, with a warning. So
  is a flow logged by an interface that is not in the region now, when an
  interface here holds its address.
* **Reference rules match.** Each connection carries the source's own
  interface and groups (`src_eni`, `src_groups`, preferring the destination's
  VPC), so a rule that admits another security group is credited.
* **Plan overlay.** With `--plan` (or `overlay` later), every accepted
  connection is marked `blocked` if the plan would stop it, or `kept` with the
  rule that still allows it.

### `sg_review.py`: one account's rules against months of traffic

`sg_review` answers the question to ask before a `plan`: what is each rule
used for, and by whom? It reads one account (the credentials' own) and writes
one HTML page that needs no server and calls nothing.

**Reading.** Per region it takes a snapshot (groups and rules, prefix lists
resolved; interfaces with their addresses, delegated prefixes and groups;
VPCs; network ACLs; VPN static routes; flow logs) and 90 days of inbound rule
changes from CloudTrail. Flow logs in CloudWatch Logs are then read in UTC
slices: hourly for the last day, six-hourly for the last week, daily beyond.
Each slice runs one Logs Insights query for every connection (by source,
target, interface, protocol, port and action), and the refused internet
sources are split out of its rows, one row each. A slice that returns 100,000
rows (the most one Logs Insights query gives, read 10,000 a page) is split in
half down to a minute; one still full at a minute is marked `cut`, and no rule
is removed or narrowed on it: sources can be missing from it. With `--egress` a second query reads
each slice's outbound connections. One that comes back full is marked too, and no outbound rule of the
region is removed or narrowed for as long as that slice is kept (12 months); inbound rules are planned as
usual. Ports from 32768 up are folded
into one, since they are mostly replies to the account's own connections. Which of them a client
used is then not known, so `approved` and the page count it for every rule of the interface's groups
that reaches those ports.

**Three timelines.** *Refused*: distinct sources turned away per period, with
what refused each (a network ACL entry, the security group, or a rule since
added). *Over-provisioned*: for each group whose every interface is logged,
the addresses its rules allowed at that time less every address seen anywhere
in the account, summed; the rules at each time are worked back from today's
through CloudTrail's changes, and a change made by rule id (whose earlier value
CloudTrail does not record) freezes that group's history and is said so.
*Active*: distinct sources let in, split by whether they were also seen in the
last 24 hours, so DR tests and monthly batches stand out before a tightening
removes them.

**Rule status.** A rule is called Unused or Tighten only with 30 days of
evidence or more (Too early otherwise). Tighten applies to a private rule wider
than /24 (`plan`'s default threshold) or a public range, with never-seen addresses; the
suggested ranges come from the same `collapse_ips_to_cidrs` that `plan` uses,
clipped to the original rule, keeping sources seen on interfaces since deleted
in the same VPC. The page offers the evidence as approved.json per region, so
`plan` can be run against exactly what was reviewed.

**Attribution and ports.** Each source address is matched, most specific first,
against the account's VPCs, the `--internal` and `--onprem` ranges and the VPN
routes; then against AWS's published prefixes (longest match, so a service
prefix wins over the general AMAZON one), the SaaS providers' published
prefixes, and the AS number table, which gives the owner, country and announced
block. An address on the Tor Project's exit list is a Tor exit whatever network hosts it. Ranges and AS
numbers in the names file win over every public list: a named range is matched with your own ranges,
before AWS's; a named AS number after AWS's. A SaaS or internet source then gets a source type (CDN, secure access,
SaaS, hosting, scanner, Tor or VPN, other) from `sg_ipintel.ORG_ASNS` by AS
number, or else from the first of `ORG_NAMES`' owner-name patterns that
matches; an owner none of whose words starts like a pattern is skipped without
trying them, which keeps the 80,000 owners to about a second. Each source is
counted once per period in its kind, its source type, its network and
each port class it reached, so the graphs can be coloured any of those ways.
The page lists the 150 busiest networks per timeline and sums the rest per
kind. Ports are classed from a fixed table of common services (`PORT_CLASSES`
and `PORT_SERVICES` in `sg_review.py`). A class names what a port usually
carries, not what listens on it.

**Verdicts.** Built from what `read` already collected, with no further AWS call. Each refused
source keeps the first and last time it was refused per target. It is then matched, in order:
sweeping many ports or targets (critical from your own ranges, info from outside); nothing refused in
the last periods (fixed since); let in on that interface and port before, refused after
(a CloudTrail change on one of its groups within two days of the first refusal that removed an entry
covering it is the cause, and the entry is rebuilt as `--ip-permissions` to restore it; otherwise
stopped working); refused by a network ACL; a new address of a client (another source with the same
name or provider let in on that interface and port, last seen within `MOVE_WINDOW`, two days, of the
first refusal); the same provider let in elsewhere; AWS health checks; your own ranges; a partner;
a known service over two or more periods; retries. Sources let in are checked against the scanner
and Tor lists and the hosting type, on the port class. **Needs attention** groups the critical, high
and medium verdicts by key and by the change, source or provider, and ranks them by severity, then
flows times days. Each marker on the timeline whose change caused refusals carries those sources
(`caused`), so the refused graph can mark it.

**`watch` and `org`.** `watch` reads the gap in the last day (`plan_read` and `run_read`, as `read`
does) and a tail slice from the last full hour to five minutes ago (`plan_tail`; tail chunks are marked
and dropped once the hourly read reaches them, so nothing is counted twice), builds the 24-hour range,
keeps only the refused-traffic items unless `--alerts all`, and keeps an id per item (key, target, name, group, change time) with
when it was posted. `org` lists the accounts through Organizations, assumes a role in each, plans every
read first so the cost is confirmed once, then writes each account's page and a roll-up of the
`summary.attention` counts and items.

**Extract rule.** This runs in the page, without the network. It groups the
refused sources listed by the first security group of the interface that
refused them, the protocol and the port. It covers each group's ticked sources
with the fewest CIDR blocks that hold exactly those addresses. A /31 is used
only when both addresses were refused, so it never adds an address that was not
seen. It writes one `authorize-security-group-ingress` per group. Sources that a
network ACL refused, or that a rule added since already allows, are left out,
because a new security group rule would not change them.

**Naming.** A source is internal (this account's VPCs, or `--internal`
ranges), data centre (`--onprem`, VPN routes, other private space), AWS (from
ip-ranges.json, with the service), SaaS (providers' published ranges, then
known provider AS numbers) or another network by AS number, owner and country
(iptoasn.com). The lists are downloaded once a day (a week for AS numbers) and
looked up locally; no address is sent anywhere.

## Known limitations

Read these before you apply a plan; they are the reason the runbook says to
review `plan.json` by hand.

* **Evidence that cannot be tied to an interface is kept everywhere.** A source
  whose destination no current network interface owns (a replaced Fargate
  task, a terminated instance, another account), a flow logged by an interface
  that is not in the region now (deleted, or another account's, even when an
  interface here holds the address), or an address added to `ips` by hand, is
  kept on every group whose rule admits it, not only the group it reached.
  Without `${flow-direction}` in the log format that includes the sending
  side's copy of a connection whose sender is deleted or in another account,
  so plans for a fleet that replaces its clients often are wider than with the
  recommended format, which drops those copies. The plan lists these under
  `unattributed_destinations` and `sources_without_flows`. An `approved.json`
  from an older version (no `flows`) is planned this way throughout, with a
  warning. This errs towards keeping access; the replacement is still never
  wider than the original rule. A flow to a gateway's interface that is here
  and carries no security group (a transit gateway attachment, a NAT
  gateway, a Gateway Load Balancer or its endpoint, by `InterfaceType`) is
  not kept anywhere: no group's rule decided it
  (`gateway_hop_records_ignored`). A flow to any other interface here with
  no group (a Network Load Balancer without groups, say) is kept per rule
  and listed under `unattributed_destinations`, as before.
* **PrivateLink.** Interface endpoints (the consumer side) are planned like
  any other interface: their network interface carries the endpoint's group,
  and flow logs record each client reaching it. The provider side is not.
  Flow logs do not record traffic from an interface endpoint to the Network
  Load Balancer behind an endpoint service, and when the NLB enforces its
  inbound rules on PrivateLink traffic (the AWS default) those rules see the
  consumers' own addresses, in their VPCs and accounts. No flow log here can
  show them, so `plan` never touches a group on such an NLB and lists it
  under `skipped_groups`. If endpoint services cannot be listed, every group
  on a load balancer interface is held back.
* **Only groups the flow logs can see.** `plan` skips any group whose VPC, or
  every interface carrying it, is outside the flow logs that fed
  `approved.json` (`skipped_groups`). When `approved.json` does not record
  that coverage (from before 2.1.0, or the flow logs could not be described),
  `plan` refuses unless given `--no-coverage-check`, and the plan says which
  (`coverage_checked`).
* **Only groups on an interface.** A group that no network interface carries
  when `plan` runs (a launch template's, an Auto Scaling group scaled to
  zero, a standby) can receive no traffic, so none seen is not evidence that
  its rules are unused. `plan` leaves it alone and lists it under
  `skipped_groups`, as the console leaves such groups out. That holds even
  when unattributed flows (to interfaces since deleted) might have been its
  own: nothing ties them to it. A group whose interfaces are all attached to
  nothing (status `available`) and saw no traffic is left alone for the same
  reason. Traffic logged before they were detached is enough to plan it. A stopped instance's interface is still attached
  (`in-use`), but writes no flow-log record at all, where a quiet one writes
  `NODATA`: `analyse` records which interfaces wrote any (`interfaces_logged`),
  and a group whose attached interfaces wrote none is left alone too, even
  after `sg_diagnose` adds a source for it. An instance stopped part way through the window
  wrote records before, so its group is planned. In both cases traffic logged
  by an interface that is gone is not theirs, even to an address they hold now.
* **Not where AWS lost the records.** AWS sometimes loses flow-log records, and
  then writes a line with log status `SKIPDATA` for the interval. A rule used
  only then looks unused. `analyse` adds up those intervals for each interface
  (`records_lost`) in the query it already runs, and `plan` leaves a group
  alone when they cover 1% of the window or more for one of its interfaces,
  about 3.4 hours in 14 days. With less, the group is planned, and its entry in
  the plan and the reason of a request made from it have the share. The share is
  of the whole window, so for an interface that was up for part of it only it is
  lower than of its own time. What an interface that is
  gone lost holds no group back, and nor does a log whose format lacks the
  fields for it (`analyse` says so). `sg_review` does not look at `SKIPDATA`
  yet, so a list from `sg_review approved` holds no group back for it, and
  Remediate can remove a rule used only then.
* **Not narrowed to replies and scanners.** Security groups are stateful, so
  replies to connections a host opened are accepted whatever its rules say,
  and flow logs record them as inbound traffic to ports from 32768 up. A rule
  covering those ports (`0-65535`, all traffic) would otherwise be narrowed
  to the servers its host called, with no warning that no client was seen.
  When every flow to a group's own interfaces that counts for one of its
  eligible rules is such a reply, or comes from a range passed with
  `plan --scanner`, `plan` holds the group back (`skipped_groups`). A port
  alone cannot tell a reply from a client of a service that really listens
  on a port from 32768 up, so such a service is held back too: the safe
  side. A group with no such evidence at all is unchanged
  (`removed_without_evidence`), and one real client means the group is
  planned as usual, its reply peers and scanners kept with it. Replies to
  ports below 32768 (a widened local port range) still count as clients.
* **Overlapping VPC ranges.** With `${interface-id}` in the log format (the
  default and recommended formats have it), each flow is tied to the
  interface that logged it, so VPCs that reuse a range are told apart, and a
  record logged by the sending side is ignored while that interface is still
  in the region (see the first point). Without `${interface-id}`, an address
  used in more than one VPC is kept per rule and listed under
  `ambiguous_destinations`.
* **Rules with no observed traffic are removed.** They appear under
  `removed_without_evidence` in the plan and in a warning. If one should stay,
  delete that group from the plan or add the expected source to
  `approved.json`.
* **IPv6 clients are kept by /64.** A replacement IPv6 rule allows the whole
  `/64` of each source seen, not the single address: anyone else in that
  subnet keeps access. It is still never wider than the original rule.
* **The window is the evidence.** Anything that did not connect during the
  analysed window is treated as unused. Use `--days 180` or more where seasonal
  traffic exists.

---

## The security group database

`sg_db.py` holds every group's rules twice: **desired** (what they should be) and **synced** (what AWS
held when last read or changed). `pending` is desired minus synced (adds) and synced minus desired
(removals, first). `observe` compares a fresh read with synced: each difference is an external change,
written to the audit trail and taken as synced, while desired stays, so `apply` would put it back.
sg_tightener, sg_compact and sg_extend write through `TrackedEC2`, a wrapper around the EC2 client that
checks the region before the first write and, after each authorize or revoke, reads the group back,
records it as synced and makes that one change to desired. sg_extend and revert run whatever is waiting,
so they first read the group and record what changed outside: anything else pending stays pending. The
audit table is append-only (PostgreSQL triggers) and each row carries the SHA-256 of itself and the row
before it. See [the database](database.md).
