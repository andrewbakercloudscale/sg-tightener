# Evidence: from flow logs to a suggestion

Part of the [reference design for running sg-tightener across an organisation](org-scale-reference.md). It covers the reader and the planner: how a platform reads flow logs for many accounts, what it keeps, and when it refuses to suggest anything.

At the CLI, `analyse` reads one window for one Region, `plan` uses it, and a person looks at both. A platform has to keep a window moving for every account at the same time, and nobody looks at the evidence before a suggestion appears. So the reader must know what it did not see.

## Read each day once

A plan over 30 days that reads 30 days every night scans each day 30 times, and Logs Insights charges by the data scanned. Read each closed day once, and keep what a plan needs from it.

1. **A day is one UTC day of one VPC.** Read it when it has ended and its last records have arrived (example: 2 hours after midnight). A late record is delayed, not lost, so do not read up to "now".
2. **Ask the log service for totals, not records.** Group by interface, source, protocol, destination port and the reply signals described [below](#what-is-not-a-client). Take only accepted inbound records (`action` is `ACCEPT`, `flow-direction` is `ingress`), or group by destination too and keep the records sent to an address of that interface. An outgoing record would turn a server the host called into a client.
3. **Fold the totals into findings, and keep the findings.** Keep the day's totals for a week, so a mistake in the folding can be put right without a second scan.
4. **Record each day:** which log groups were read, whether every part came back, which interfaces wrote any line, and for how long records were lost.
5. **The platform never scans a stored day again on its own.** A retry reads only the parts that are missing. A full second read is something a person asks for, with the estimated cost in front of them.

A **finding** is one line: this interface was reached from this range, on this protocol and port, first on this day and last on that day. The range is a /24 for IPv4 and a /64 for IPv6. Findings grow with the number of distinct callers, so with stable callers a longer window costs little once the days are in. They also hold less about people and machines than records do: no single address, no amount of traffic.

Findings can only be added to. Reading a day twice, or finding a late record, moves a last-seen day forward and does no harm. Drop a finding when it has not been seen for the longest window you plan on, plus a margin.

### Planning from findings gives nearly the same plan, with four conditions

`build_plan` takes flows, not findings, so hand it stand-in rows: one row per finding, with an address from its range as the source. That works because the planner leaves a rule of a /24 or narrower alone, and a wider rule holds all of a /24 or none of it. Pass `min_prefix=24`, so it never writes a rule narrower than what you kept.

- **Give each row an address of its interface as the destination.** Set `interface` to the interface id and `dst` to an address that interface owns. When `dst` is missing or belongs to another interface, the planner takes the row for the sender's copy of a connection and leaves it out without a warning, and the rule then looks unused. The plan counts these rows in `sender_side_records_ignored`. Pass a finding of an interface that is gone with its old id: the planner then keeps it for every group.
- **Keep the number of addresses seen, and hand over as many stand-ins.** The planner widens a replacement past a /24 when enough of the wider block was seen (`tolerance`). One stand-in per range hides a full subnet, and the plan comes out narrower than it would from the records. Do not add up the daily numbers, because a steady caller counts again each day. Take the highest day. That can still be too few, and a replacement then comes out narrower than from the records, but it covers every range that was seen.
- **Keep approved scanners apart.** When a /24 holds a scanner range and a client, one stand-in can land on the scanner's side. The client then disappears from the evidence. Make "inside an approved scanner range" part of the finding's key.
- **Fold ports into ranges only if you keep the range.** A finding for ports 1024 to 2000 that comes back as port 1024 narrows a wide rule to that one port, and a rule for port 1500 loses its evidence and goes.

Prove it on your own data before you trust it. Plan the same days from the records and from the findings, and compare the plans. Then do the same with random made-up groups, because real data rarely holds the awkward cases. Break the folding on purpose once and check that the test notices.

## Reading every account from one place

With a CloudWatch monitoring account and cross-account observability, one read-only role can query the flow-log groups of every linked account. The reader then holds no role in any target account. Three things differ from a query in the account itself:

- name the log groups by ARN (`logGroupIdentifiers`). A name alone means a log group in the monitoring account;
- the limit on concurrent queries belongs to the monitoring account and Region, and every caller shares it, dashboards included. Agree a share, and keep pods × queries per pod inside it for all your environments together;
- `DescribeLogGroups` with `logGroupNamePattern` returns the ARN, the name and the creation time, and no `retentionInDays`. Ask with `logGroupNamePrefix` or `logGroupIdentifiers`, because you need that value to know whether the log still holds the day.

If you already have a flow-log archive or an API over one, use that instead. Ask one thing of it: a record, per VPC and day, that says the data is complete. Without that record you can't tell "nobody connected" from "nothing was stored".

A query returns a limited number of rows and may run for a limited time. **Treat a result that reaches the limit as cut**, whatever its status says, and read the two halves of that time instead. Stop halving at a minute. When one minute still reaches the limit, group more coarsely, and if that is cut too, the day is not whole.

Longer parts are usually cheaper per hour than short ones, because each query also scans some data outside its own time. Measure it on one VPC before you choose a size.

## Know when a day is whole

"No record" and "not recorded" look the same in a result, and only the first is evidence. A day of a VPC counts as whole when all of these hold:

- the VPC has an active flow log of all or accepted traffic;
- the day has ended, and its last records have had time to arrive;
- every part of the day was read, and none failed, ran out of time or was cut;
- every log group read was created before the day began, and keeps events for longer than the day is old;
- the log groups read are really this VPC's. Check that the interfaces in use show up in them, except those of stopped machines.

Then look for gaps inside a whole day:

- **`SKIPDATA` records.** The flow-log service writes one when it skipped records for an interface, with the start and end of that interval. It says that records were skipped and never how many. Add up the time per interface, count overlapping intervals once, and hold a group back when one of its interfaces lost more than a small share of its time (example: 1%). Below that share make the suggestion, and show the lost time to the person who approves.
- **A silent log.** A `NODATA` line says that an interface had no traffic in that interval. In the logs we looked at, interfaces of running machines and services kept writing whether they had traffic or not. AWS does not promise a line for every interval, and a single 10-minute sample missed a few interfaces that were in use, so check it on your own log and never judge by one interval. When a whole VPC writes nothing for several intervals (example: 20 minutes), take that time as not recorded, unless you know that everything in it was stopped.
- **An interface that writes nothing at all.** Its machine may be stopped: in the same logs, a stopped machine's interface wrote nothing after the stop. A stopped machine receives nothing, so its silence does not show that its rules are unused. A machine that ran on only one day of the window also wrote, so count the days on which each interface wrote.
- **Time you could not measure is not covered.** An empty answer or a failed query about lost records is not "no loss".

One missing day in the window means no suggestion in that Region. That is strict, and it is the right side to be wrong on. Expect to spend more time on this part than on anything else in the platform.

## The window

- **Plan on a fixed window, and store it with each suggestion** (example: 30 days). Show its first and last date on the page and on the request, because an approver knows about the year-end job and the platform does not.
- **A log that keeps fewer days than the window** can still be used for non-production. Start with the days it holds (example: at least 7), and let the window grow as the reader stores days of its own. For production, wait until the window is full.
- **Every VPC of a Region uses the same window**, so that groups in one plan rest on the same days.
- **Keep findings longer than the window if you want to look further back.** Let the older ones only protect a rule. "Last used 70 days ago" is a good reason to ask before removing. It is not a reason to add anything.

### How old is the rule

A rule added last week has one week of evidence, whatever the window says. AWS does not give a rule's creation time when you describe it, so note when the inventory first showed each rule, and treat a rule younger than the window as undecided.

One exception matters: **a rule the platform itself put in place of an older one takes over the age of the rule it replaced.** Without that, each tightened group is "too young" for a whole window after every change.

## What is not a client

An accepted inbound record does not always mean somebody uses a rule. Security groups are stateful: the answer to a connection the host opened is let in whatever the rules say, and the flow log shows it as accepted inbound traffic. The planner gets no source port and no TCP flags, so it cannot tell such an answer from a client. It keeps the ports from 32768 up when it saw any, and holds a group back when it saw nothing else. A reader of your own can do better if the log format has `tcp-flags` and `srcport`:

- a TCP record that shows SYN and ACK is an answer, because a client opens with SYN alone;
- a TCP record without SYN, from a well-known server port to a port from 1024 up, is most likely a later part of an answer, unless that port is a known server port too. Keep the list of known server ports short, and leave ports below 1024 off it unless you need them. Linux NFS clients call port 2049 from ports 665 to 1023 by default, so 873, 993 or 995 on that list hides real clients when 2049 is not on it;
- UDP has no flags. Take only what you can name for certain, such as DNS answers from port 53.

Keep a record when you are in doubt: a rule kept too long is a smaller mistake than a client cut off. The one that gets lost this way is a client on a connection older than the window that never reconnects.

Four more kinds need a rule of their own:

- **Approved scanners** touch every port of every host. A group that only a scanner reached has no client. Let your security team keep the list, with small ranges. A NAT gateway or a shared subnet does not belong on it.
- **Monitoring and other tools that must always get in** are the opposite: they may connect rarely, and losing them hurts. Keep a second list for them, described under [Always-keep lists](org-scale-changes.md#always-keep-lists).
- **Traffic of an interface that is gone** belongs to no group you can name, so the engine keeps it for every group whose rules admit it. A cluster replaces its nodes all the time, and one database group can collect the callers of every node that ever lived. Record which groups an interface carried while it exists, and you can tie most of that traffic later.
- **Health checks and answers seen at a load balancer.** Count a load balancer's own checks as a client of the target. At the load balancer, do not take a target's answer for a client.

## When there is no suggestion

`build_plan` holds back a group that is on no interface, that is only on unattached interfaces and saw no traffic, that has attached interfaces of which none wrote a flow-log record, that has an interface with `SKIPDATA` in 1% of the window or more, or that only scanners or answers reached, if you pass `flows`, `interfaces`, `logged`, `lost` and `scanners`. `logged` is the ids of the interfaces that wrote any record in the window, `NODATA` included. `lost` is `{interface id: share}`, with the share from 0 to 1 and overlapping intervals counted once. It also accepts `None` for `flows`, `interfaces`, `logged` and `lost`, and then plans without those checks. The refusals about flow-log coverage and PrivateLink belong to the CLI's `plan` command. A platform that calls `build_plan` gets none of them, so put them in one wrapper that every plan goes through, and refuse a call without `flows`, `interfaces`, `logged` or `lost` there.

**Refuse the whole account and Region when** interface or flow-log coverage data is missing, an input is too old (example: 48 hours), or a day of the window is missing for one of its VPCs. When the PrivateLink endpoint services cannot be read, hold back every group on a Network Load Balancer.

**Hold a group back, with its reason, when:**

- it is on no interface, or only on interfaces attached to nothing. Its rules start to work when something attaches it, so still show it to the owner;
- no client was seen: no traffic at all, or only scanners or answers. `build_plan` holds back only the second kind. For the first it plans to remove every wide rule, unless none of the group's attached interfaces wrote a record;
- one of its interfaces is not covered by a flow log, or lost too many records;
- none of its interfaces wrote anything at all in the window. Give this as the reason, and not "no traffic was seen": its machines may be stopped;
- it is on a load balancer behind a PrivateLink endpoint service. The provider's flow log doesn't show the consumers;
- it is on something whose callers your flow log doesn't show in full. Check each managed service once, by comparing clients in the log with the service's own connection count, before you let its groups in.

**Decide what to do when only some of a group's interfaces wrote nothing, or wrote on only a few days.** The plan then rests on the machines that ran, and a stopped one can find its callers refused when it starts again. Hold the group back if you cannot accept that. If you plan it anyway, look at the group's refused traffic again on the day such a machine starts.

**Check the plan that comes back too.** Refuse a plan that touches a group you told the planner to skip, adds an IPv4 rule narrower than your floor, or takes access from an always-keep address.

## Ranges that will change by themselves

A plan shows where callers were. Where they will be tomorrow is sometimes known, and then it is better evidence:

- **Pods and autoscaled machines** take any free address of their subnets. When callers come from a subnet set aside for them, allow the subnet's range, even if only some of its /24s were seen. This is wider than the evidence, so show it as its own kind of rule with the reason beside it, and only do it inside a rule the group already has.
- **A caller with a new address at each start** is better named by its security group. A rule with a group as its source only works in the same VPC or across a VPC peering in the same Region. Through a transit gateway it has to be switched on, on the gateway and on both attachments, and it does not work through an inspection firewall.
- **Shared addresses.** Behind a NAT gateway or a proxy, one address stands for many clients. The flow log cannot tell them apart, and nor can the rule.

## Keeping the work small

- **Fold while you read.** Merge each page of results as it arrives, and never hold a day in memory.
- **Parse each address once.** A day holds millions of rows and only thousands of distinct addresses. In Python, turning text into `ipaddress` objects can take most of the time of such a loop. A cache around the parser, or whole numbers instead of objects, is a few lines.
- **Set a limit per group, and refuse above it with a reason.** One shared group on thousands of interfaces should not take the planner down for everyone else. Never cut the evidence to make it fit.
- **Watch how fast findings grow.** A VPC where every caller has a new address each day keeps growing for the whole window. Raise an alarm well before a limit, and don't pay for a scan whose result you couldn't store.
- **Newest day first.** A backlog should never keep yesterday waiting. After that, read the days the log will lose soonest.

## Say what was measured

The words on the page are part of the evidence. "No traffic was seen from 1 to 30 November" is a measurement. "Unused" is a conclusion, and sometimes a wrong one.

- Give the dates, and the time that was lost.
- Give "could not tell" as its own answer, apart from "no" and "none".
- A group on several interfaces shares its rules with every one of them, and a host with several groups is as open as the widest. Do not call a group closed because its own rules are narrow.
- Show how old each piece of data is, next to the data.
