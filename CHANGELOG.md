# Changelog

## 5.70.0 - 2026-12-28

**When you upgrade from 5.69.0:**

1. After `git pull`, run `./install.sh` or `pip install -r requirements.txt`: boto3 and botocore 1.42.96 or later are needed. If the console is always running, run `python sg_console.py install` after that.
2. Update the read role from [iam-policy-read.json](iam-policy-read.json) or [iam-policy.json](iam-policy.json). New are `logs:DescribeLogStreams` (without it `plan` does not hold back groups on stopped instances), `logs:DescribeQueries` and `ec2:DescribeManagedPrefixLists`. All three only read, and nothing stops without them.
3. Make `approved.json` again, with `analyse` or `sg_review approved`, before you plan. A list from an earlier version lacks what the new checks need.
4. `plan` now narrows ports as well as sources. `plan --no-narrow-ports` narrows sources only.

- **`analyse` finds the records that AWS lost, and `plan` holds back their groups**: AWS sometimes loses flow-log records and writes a line with log status `SKIPDATA` for the interval. `analyse` dropped those lines, so a rule used only then looked unused and `plan` removed it. `analyse` now adds up the intervals for each interface, from a log group in the query it already runs, and writes the share of the window to **approved.json** (`records_lost`) with a warning. `plan` and `asset-plan` hold back a group on an interface with 1% or more, the share [docs/org-scale-evidence.md](docs/org-scale-evidence.md) already gave as its example; with less, the group is planned and its entry in the plan has the share. The text of an asset plan, and the reason of a request made from either plan, say it too. A caller of `build_plan` passes it as `lost`; without it plans are the same as before. An `approved.json` from before this has no `records_lost` and holds nothing back: run `analyse` again. A log that lost thousands of intervals takes more queries to read, as each is a row of the answer. A log format without `interface-id`, `log-status`, `start` or `end` cannot tell, and `analyse` says so. `sg_review` does not look at `SKIPDATA` yet: a list from `sg_review approved` has no `records_lost` and does not say so, and a plan made from it can still remove a rule used only then. The same goes for Remediate and the review page (#138).
- **`plan` keeps every client the review page shows**: the list `sg_review approved` writes (and **approved.json** on the page) left out clients the page counts, so `plan` and `asset-plan` removed rules the page calls in use. Left out were: a client that is another interface of the same account, a client of an address in a prefix delegated to an interface (the pods of an EKS node), and a client on a port from 32768 up. The page itself also called a rule unused when its only client was an interface of the same account and the server it called has since been replaced. All now count. `read` does not store which port from 32768 up was used, so the list gives such a client the whole range (new `dstport_to` in a flow) and it counts for every rule that reaches those ports. As with a list from `analyse`, a group seen only on those ports is now held back, since they may all be replies. `asset-plan` still takes a replaced server's clients only when the asset now holds that server's address. **Make the list again and plan from it with this version**: a list made earlier has these gaps, and an earlier `plan` does not know `dstport_to`.
- **A rule taken out after the read stays out**: Tighten, Remediate and `sg_db.py propose --plan` ask to replace a rule by narrower ones. When someone had removed the rule, the removal was dropped, as there was nothing to remove, and the narrower rules were still added: access taken away on purpose came back for the clients seen. Those rules are now left out, together with any removal they were to make up for, and the request's reason and the page say how many. The same goes for the wider block of an `sg_compact` plan. That holds from the moment the removal is approved, also when a newer read sees traffic through the rule because it is not applied yet: add a rule for clients that should get in. A pending request that replaces a rule taken out since can no longer be approved, and Remediate refuses a merge that lets in what one of its groups no longer wants. A rule added in AWS outside the tool, and one that an approved request narrows but that is not applied yet, are replaced as before, except for clients that were also inside another rule of the group whose removal is approved: add a rule for them. What is not checked is in [docs/database.md](docs/database.md) (#126).
- **One region refused no longer hides the others**: Remediate stopped at the first region it could not propose for, and the pages showed only its error, not the requests already made. Each region is now said, and **Apply to AWS now** in the Tighten window leaves a refused region alone.
- **An outbound query at the row limit is no longer taken as complete**: with `read --egress`, a slice with more outbound connections than one query returns was kept with the rest missing, and nothing said so. A rule used only for a missing destination was offered for removal, with the command. `read` now says OUTBOUND NOT COMPLETE, and no outbound rule of that region is offered for removal or narrowing; inbound rules are not affected. The review page's own "Outbound wider than used" finding is held back too, also where hours were cut or failed: it kept its commands there, and went to Security Hub. That lasts as long as the read keeps such hours, up to 12 months. Hours an earlier version kept with a full query are known by their size (exactly 10,000, 50,000 or 100,000 outbound rows, or more than 10,000 where a region takes several queries), and the next `read --egress` whose `--days` reaches them reads them once more; where the log no longer holds them, they stay marked (#123).
- **`sg_review read` counts every cut hour it asked for**: `read --days 1` starts at a six-hour boundary and reads 24 to 29 hours, but the warning about hours cut at the row limit counted the last 24. It named too few, and said nothing when only the oldest ones were cut.
- **`sg_db.py asset-plan`, `asset-propose`, `asset-apply` and `asset-revert` refuse with a sentence**: a refusal, such as a list with cut hours, ended in a Python traceback.
- **`sg_diagnose` can add to a list from `sg_review approved`**: with a refused client whose earlier connection to the same address and port was in the list, it stopped with a `TypeError` and added nothing.
- **Hours that failed to read remove and narrow no rule**: a rule used only in hours that failed (a query that timed out, a throttled account) was "Unused", and Remediate removed it on "No connection matched this rule in 90 days", part of which nobody had seen. `sg_review approved` said nothing either, so `plan` revoked it too. Such a rule is now Incomplete, as with hours cut at the row limit, and its note says how many hours failed and since when. `plan` and `asset-plan` refuse the list (`flow_log_check.failed_hours`), until a `read` whose `--days` reaches back to those hours has read them. Hours that failed before the first or after the last hour read change nothing. The outbound fixes likewise leave a rule as it is while hours of its region were cut or failed, and show a command only for a rule to narrow or remove. A region where no hour was read gives no `approved.json`: it was an empty list, which `plan` took, to revoke every rule there. A read that was stopped part way through a failed day dropped the mark from the hours it had not reached; they stay failed. Remediate no longer says that the flow logs support every rule when some were held back. **Days that nobody read no longer count as days a rule was unused**: not those between two reads, nor those no log group of the region held any more, which came back empty. The rule's note, Remediate, Tighten and `days` in `approved.json` now count the hours read, so the figure can be lower than before. Such hours hold back no rule, also where they had failed before: no later read can bring them in. Empty hours saved by 5.69.0 or earlier do not say that the log group had let them go, so they still count, and so do hours that only another log group of the region held (#124).
- **`sg_review read --egress` keeps what was read before**: the first read with outbound traffic deleted every slice of its regions, back to a year, before it asked whether the cost was fine. After a "no" or a failed read the account had nothing left, and hours past the log group's retention could not be read again. An hour now stays until it has been read again with outbound; hours before `--days`, and hours the log group or the S3 bucket no longer holds, stay without it. A "no" also leaves outbound off for later reads, and the question gives a cost, where it said that the cost was unknown. That cost is twice that of a read without outbound, no longer one and a half times: the outbound query scans the same log a second time. The review page says for how many of the hours outbound was read, and a too-wide outbound rule is offered for removal only where outbound was read in its own region, with the hours that rests on; hours past the log's retention, or whose outbound cannot be told apart, no longer count. An hour that fails to read on such an account is no longer tried, and billed, on every run of `watch`, but after an hour, then two, as on other accounts (#125, #127).
- **Tighten, Remediate and the review page's plan file ask to remove the ICMP or ESP rule the group holds**: the review holds "any ICMP type" and "any port" as 0 to 65535, and the change was asked for in that spelling. The database holds no such rule, so the removal was dropped without a word and only the narrower rule was asked for, with an ICMP code no rule here had: the wide rule stayed. Remediate did this for every ICMP and ICMPv6 rule of any code and for protocols without ports (ESP, GRE), Tighten for those without ports, the plan file for both. ICMP type 0 and every type from one source are now two rules with a button each, the group view finds the verdict of ICMP, all-traffic and portless rules, and the apply preview no longer takes ICMP type 3 code 4 for a rule that still lets in all of type 3. Rejected traffic's Propose for a refused ping asks for every ICMP type, as flow logs do not record the type (it asked for type 0 code 0, a ping's reply), and the dialog shows the rule beside every Propose button. A read saved before 5.69.0 does not say which ICMP type a rule of any code has: read the account again to narrow such a rule.
- **`sg_review read` reads up to 100,000 rows a slice, not 10,000**: a Logs Insights query can return up to 100,000 rows, 10,000 a page of results, but sg-tightener asked for 10,000, so a busy VPC's slice filled and was halved again and again, down to a minute; a VPC that fills 10,000 rows in a minute fits 100,000 in about ten: ten times fewer queries, and a minute-long query scans several times the bytes an hour that a longer one does. Queries now ask for 100,000 rows and `run_query` follows `nextToken` until the last page, keeping each page only as rows, and stops at 100,000 rows or when the read is stopped (a read stopped between pages is not kept). **boto3 and botocore 1.42.96 or later are needed** (`requirements.txt`: after `git pull`, run `./install.sh` or `pip install -r requirements.txt` before `sg_console.py install`, which copies the venv's packages as they are): older botocore drops `nextToken`, so a full slice would come back as its first 10,000 rows and be kept as complete; with an older one each slice now fails, saying so, before any query is run. Memory: a slice of 100,000 rows peaks at about 125 MB while it is read (measured through botocore), but a busy hour is several such slices, all held until the hour is read. In a simulated read of a VPC with 576,000 rows an hour, eight hours at once peaked at about 1.6 GB, and each hour took about half a minute of processor time to parse, one at a time. So that this does not grow with the read, a read now saves whenever 500,000 rows wait (not only every dozen slices), reads a six-hour or day-long slice an hour at a time once an hour of that region has filled a query, and holds each repeated address, interface and port of a slice once; `read` also drops the rows it has saved and does not load those of earlier reads (outbound rows apart), as the console's reads already did, while `watch` and `org` still hold what they read, since they report on it. A VPC that filled 10,000 rows in a minute was read as the busiest 10,000 rows of each slice; unless a minute of it fills 100,000 too, it is now read in full, which can be tens of times more rows to read, store and report on. A full slice's rows are let go before its halves are read (each level of a split held its rows until its halves were read, which at 100,000 rows would have been several times that). A slice that returns 100,000 rows is split as before. Slice lengths learned under the old limit (each region's `slice`, and `whole` for a region where even a minute filled 10,000 rows) are dropped once and learned again on the next read, since a slice that short never fills the new limit and would never grow back; hours already read and kept cut are not read again. An Athena slice is marked as missing refused internet sources only when it fills Athena's own 50,000-row cap, not at 10,000. `sg_tightener.py` (`analyse`) still stops at 10,000.
- **Flow logs read through a CloudWatch monitoring account**: new `--logs-profile P` on `sg_review read`, `watch` and `org` runs the Logs Insights queries in a monitoring account the accounts read are linked to (CloudWatch cross-account observability, log groups shared) and names each log group by its ARN (partition from the client, so China, GovCloud and the isolated regions work), so one role there reads every linked account's flow logs. A `--logs-profile` that does not exist stops the command before the cost prompt. Flow-log settings and security groups are still read in each account. Queries now always pass `logGroupIdentifiers`, which takes names as well as ARNs: plain names on the usual route, unchanged. A running query on another account's log group is polled for its results, since `DescribeQueries` takes a log group name only. What each side needs is in [docs/permissions.md](docs/permissions.md#reading-through-a-monitoring-account).
- **`sg_review read` counts only the slices it read**: with every query refused it still said "read 26 of 26 slices", pointed to the report and exited with 0. It now leaves out a slice of which any part failed, and when that is every slice it says so and exits with 1. With `--logs-profile` and `AccessDeniedException` it also asks whether the account is linked to the monitoring account. `org` lists an account of which nothing could be read as not read, with AWS's reason, and not as an account without flow logs; one with anything read keeps its page, and a warning says how many slices failed. `watch` counts the same way. The console's read still counts slices as before.
- **Hours cut at the row limit remove and narrow no rule**: where even a minute of a network's flow logs holds more than 100,000 rows, a read keeps the busiest rows only, and a source that calls less often is not in them. A rule nothing was seen to use there was still "Unused" and one with few sources "Tighten", so Remediate removed or narrowed rules that may be in use, while the review page said that they were marked Incomplete. They are now: Remediate leaves such a rule as it is, its ports too, and counts it, and in Remediate a time range without those hours is judged as before. The texts beside such a rule no longer say that nothing uses it. `sg_review approved` writes how many hours were cut (`flow_log_check.cut_hours`), and `plan` (unless given `--no-coverage-check`) and `asset-plan` do not take such a list. This replaces the choice of 5.26.0 to narrow on such hours.
- **`sg_review read` says when hours are cut**: it ended with "read 2 of 2 slices" and nothing else, like a full read. It now warns how many of the hours read were cut at the row limit, also when there is nothing left to read.
- **A failed piece of a busy hour no longer takes the finished ones with it**: an hour split to fit the row limit was lost whole when one piece failed, and all of it was read and billed again. Only the piece that failed is read again now. When AWS throttles a piece to its last try, the rest of the slice, also one read by the hour, is left for the next read and not tried as long again. A slice of an earlier version that is read again (cut at the row limit, or read without some of its log groups) now stays until all of its hours have been: one failed piece, or a stopped read, no longer leaves hours missing (#115), and it stays for good where one of its log groups no longer holds those hours, as nothing can bring them back. While both are held, connections count twice in the hours read again. A reply with status 408 is asked for again, as a dropped connection is.
- **`plan` needs less processor time**: `build_plan` built address objects for every address of every rule, and asked each rule about every flow that could have reached its group. It now works on whole numbers, and asks a rule about each protocol and port seen, not about each flow. On made-up traffic that took about 30 to 45% off. Plans are the same.
- **`analyse --s3-bucket` holds each flow once**: it kept a row for every matching record in the bucket and dropped the repeats at the end, so its memory grew with the size of the log. It now grows with the number of different flows. `approved.json` is the same.
- **`plan` holds back a group only on stopped instances**: a stopped instance's interface stays attached (`in-use`), so its group was planned, and as nothing could reach it every rule looked unused and was revoked. Such an interface writes no flow-log record at all, where a quiet one writes `NODATA`. `analyse` now records in `approved.json` which interfaces wrote any record (`interfaces_logged`), and `plan` and `asset-plan` leave a group alone when none of its attached interfaces did, whatever `sg_diagnose` added for it since. For a log group this comes from the last event time of each interface's log stream, which scans no log data, and needs **`logs:DescribeLogStreams`** (added to both IAM policies): without it `analyse` warns and such groups are planned as before, as they are from an `approved.json` written before this. An instance stopped part way through the window wrote records before, so its group is still planned. Remediate in the console is unchanged.
- **`analyse` records the days its log group can hold, not the days asked for**: a CloudWatch log group that keeps 7 days, read with `--days 30`, wrote `days: 30` and nothing said 23 days were missing, so a rule used only before that looked unused over a month. `analyse` now reads the group's retention and creation time (`logs:DescribeLogGroups`, already in the shipped policies), writes the whole days it could hold and adds a warning to `flow_log_check.warnings`; when they cannot be read it says so and keeps the days asked for. A busy group like that no longer stops `analyse`, `sg_diagnose`, `sg_extend` or `sg_viz` with AWS's `MalformedQueryException` when a full answer is split and the older half is past its retention: that half is empty, with a warning. A flow log started later than its log group is not noticed, and an S3 bucket's lifecycle rules are not checked.
- **`plan` holds back a group only on interfaces attached to nothing**: it held back a group on no network interface, as no traffic can reach it, but planned one whose only interfaces are `available` (left behind by a terminated instance, or kept for a standby), and revoked every rule it could narrow as unused. Such a group is now listed under `skipped_groups` with its own reason. One attached interface that wrote a flow-log record, or traffic logged to one before it was detached, is enough to plan it as before (an `approved/v1` file ties no traffic to any interface, so there such a group is always held back). `sg_db.py asset-plan` on an unattached interface that saw no traffic keeps the rules it has. The console's Remediate does not have this check yet.
- **Port narrowing adds no ICMP nobody used**: an all-traffic rule narrowed by port became, for each source, the service ports seen plus all ICMP, so a database server reached on TCP 1433 by five clients got five ICMP rules it never needed. In `plan` and Remediate an all-traffic rule narrowed to TCP and UDP now gets no ICMP when none was seen through it: the rule would have admitted and logged any, and Path MTU discovery's "fragmentation needed" rarely reaches a TCP service, as Transit Gateway clamps MSS. ICMP seen through it still keeps it all traffic. `NARROWED_ICMP` in `sg_tightener.py`, empty by default, gives every such replacement ICMP again: `(("1", 3, 4),)` for type 3 code 4 (ICMPv6 Packet Too Big for an IPv6 source in Remediate). Ports from 32768 up are still kept as one range: telling replies from new connections needs the source port, which neither `approved.json` nor the review's reads record (#102). New `plan --no-narrow-ports` (`build_plan(narrow_ports=False)`) narrows sources only, each replacement keeping its rule's protocol and ports, as before #96. The plan schema is unchanged (#101).
- **A change request from a plan no longer removes a rule the plan gives back**: without `--min-prefix`, `plan` can revoke a rule and authorise the same rule again (its sources fill it). `sg_db.py propose` turned that into a remove and an add, then dropped the add as a rule still wanted, so the request removed the rule with no replacement and, applied, cut every source in it. The console's Remediate could send the same pair. A change request now leaves out a rule it both removes and adds in one group, whoever proposes it (#93).
- **`plan` and Remediate narrow ports, and all-traffic rules**: `plan` narrowed only sources, so a TCP 0-65535 rule from `10.0.0.0/8` became TCP 0-65535 rules from the sources seen; the console's Remediate narrowed TCP and UDP ranges but left an all-traffic rule all traffic. Both now give each replacement the ports seen through the rule it replaces: a TCP or UDP range cut to the ports seen, and an all-traffic rule cut to the TCP and UDP ports seen, one rule per protocol, when nothing else was seen through it. A port seen from 32768 up keeps 32768 to the top of the rule as one range: mostly replies, but a flow log cannot tell them from a service listening there (Windows dynamic RPC), so it is kept; only high ports seen leaves the rule as it is. ICMP or any other protocol, a record with no protocol or port, or more than 8 ranges of ports keep the rule's protocol and ports, narrowed by source only. When ports would take a group past its rule budget, `plan` narrows the whole group by source only if that needs fewer rules, and says so in `ports_kept`; Remediate gives up the ports of one rule at a time, the one that saves the group most rules first, until the group fits (or, where rules write the same ports and only save one together, of the rest at once, less any that saved nothing), and says so in each rule's note. IPv6 replacements keep their ports, and `plan --scanner` probes are no client's ports. A rule that saw no traffic but is exactly what another rule's ports narrow to is kept, and not listed in `removed_without_evidence`. `sg_db.py asset-plan` narrows ports too, as it uses `plan`. A client that uses a low port only rarely, outside the flow-log window, loses access to it, as with sources. Remediate counts an all-traffic rule as 65,536 ports (it counted one), no longer narrows the ports of a rule whose list of ports seen may have been cut (200 or more), and counts the ports of sources seen only on interfaces since deleted, as it already kept those sources (#94, #97).
- **`build_plan` checks `scanners` as `plan --scanner` does**: called from Python, it took any IPv4 range, so `0.0.0.0/0` held back every group that had a client and a public range held back nothing. A range that is not an IPv4 address or CIDR inside a private block (RFC 1918, or `100.64.0.0/10`) now raises `ValueError` with the CLI's wording (#91).
- **A failed IP feed keeps its last ranges**: one SaaS or threat feed failing a refresh (an error, or a reply with no ranges) dropped that provider's ranges until the next good refresh a day later, so its addresses lost their provider or threat label. A failed feed now keeps its saved rows, in its place in the feed order, except in an address family another feed of the same name answered for (Cloudflare and Spamhaus DROP publish IPv4 and IPv6 apart), so a range the answering feed dropped does not come back. With every feed down nothing is written and the next run retries. Kept rows do not yet expire.
- **Two-person approval compares the person, not the whole ARN**: an assumed role is its session name (any case, account or role), so one person in two Identity Center permission sets or accounts can no longer approve their own request; an IAM user is its name in its account. The Change requests page offers Approve by the same rule. On a shared role with a fixed session name, two people now count as one.
- **`sg_ou_report --securityhub` keeps findings open where this run's scan failed**: a region (or a whole account) whose scan raised archived every finding it had sent before, as if each were fixed. They now stay open until a run scans that region cleanly. An error from an optional check (PrivateLink, reachability) does not count, so a role without those permissions archives as before.
- **`plan` refuses when `approved.json` does not record its flow logs' coverage**: with `flow_log_check.resources` `null` (the flow logs could not be described, were delivered from another account, or the file predates 2.1.0) it planned every group, so a group no flow log saw had its rules revoked with no evidence, and only a warning said so. It now refuses before listing anything; `--no-coverage-check` plans every group as before. Every plan records `coverage_checked`, and `sg_db propose` marks a request made from a plan with `coverage_checked: false` in its reason (#23).
- **`plan` holds back a group reached only by replies and approved scanners**: a rule covering ports from 32768 up was narrowed to the servers the group's own host called (replies, which security groups admit anyway) and to scanners, as if they were clients, with no warning that no client was seen. Such a group is now listed under `skipped_groups`. New `plan --scanner CIDR` (repeatable) names approved scanner ranges.
- **`plan` no longer credits a gateway's traffic to every group**: a flow record to a transit gateway attachment's or NAT gateway's own interface (which carries no security group) was kept on every group whose rule admitted its source, so hosts that only sent through the gateway were added to every narrowed rule. Such records are now left out, as the review reads already leave out records to any interface with no group, and counted under `gateway_hop_records_ignored` in the plan. Which interface is a gateway's is read from its `InterfaceType` (`transit_gateway`, `nat_gateway` or the SDK model's `natGateway`, `gateway_load_balancer`, `gateway_load_balancer_endpoint`): a record to any other interface with no group, a Network Load Balancer without groups say, or of a type not known, is kept on every rule that admits its source and listed under `unattributed_destinations`, as before (the review reads still leave it out) (#90).
- **`sg_review read` reads every log group, not the first 50**: Logs Insights reads at most 50 log groups a query and `run_query` passed `groups[:50]`, so in a region with more than 50 flow-log groups in one format, traffic seen only in groups 51 onward was dropped and a rule only they used could be offered for revoking. Each query set is now read 50 groups at a time, `run_query` refuses more than 50, and hours read before this in such a region are read again once by `sg_review read` (or the console's read) and replaced; slices read since are stamped `g50`. A slice does not record whether Athena read it, so hours Athena can now reach are read again too, through Athena. `watch` leaves this re-read to `read`, so a day of it cannot push every watch run over `--max-cost`. `estimate()` prices the re-read at the old, lower rate, and a region whose groups later grow past 50 re-reads its older hours once.
- **The answer first**: the review page opens with how many findings need attention and the first three to act on; the console Overview opens with what is waiting on you, and folds the AWS sign-in card to one line when accounts are already read and nobody is signed in.
- **Review page**: a section bar with counts that stays in view; Refused and Active show 50 rows at a time and sort by their headings (print and PDF keep every row); a bar on each rule for how much of it was used; a reason shared by several rules is written once above the table; **Summary PDF** prints the answer and every Needs attention item alone.
- **Risk overview**: the accounts to start with are listed above the chart with why each is critical; fewer than six accounts or owners are drawn as ranked bars; the first eight bubbles are numbered on the chart and in a key under it, and the list's rows carry the same numbers; **Owner pack PDF** prints a summary page and one page for each owner.
- **Change requests** that add or remove rules say how many of each, and mark an added inbound rule open to `0.0.0.0/0` or `::/0`.
- **PDFs**: one heading for every export, `Page n of m` on every page, explanations as compact notes, and **Export PDF** on Change requests, Audit trail and Outbound with every row the tab lists for the filters (the audit trail's newest 2,000, Outbound's 20 for each account), not only the 50 on screen.
- **Counts** in the console print as `1,234` on every computer, whatever the browser's language (they followed the browser before). Risk levels have their own colour names (`--sev-*`); the colours are unchanged.
- **Explanations fold**: **Hide explanation** folds a tab's boxes to one line and the tab remembers it; **Top** returns to the start of either page.
- **The apply preview and apply order find the flow logs' evidence**: the review keys a rule by protocol number and ports 0 to 65535 for all traffic and every ICMP type or code, while the console looked verdicts and flow-log hits up in the database's spelling, so the preview never showed who used a rule being removed or which seen sources it cut off, and the least-impact order ignored flow-log use. `sg_db.hit_key` now writes the review's spelling. Tightening an ICMP rule from the console (or proposing one from the review page) turns that spelling back into the database's: a type keeps its type with any code, and because type 0 with any code and every type are both 0 to 65535 in the review, the group's own rule from that source decides which, an added rule follows the kind its request removes in that group (or else the group's any-code rules of that direction and protocol), and holding both or neither is refused rather than guessed, naming the group and source (#11).

## 5.69.0 - 2026-12-03

- **Every screen explained in plain language**: each table, chart and popup opens with *What you are looking at*, *Why it matters* and *What to do*, the words it uses explained, and the earlier technical text behind a **Technical detail** button; each page says what it is for. Written for people who do not work in networking.
- **Long tables in pages of 50**, with Previous and Next above and below: Every asset (was cut at 500), Largest external exposure (was the top 15), Flow log coverage, Change requests, Risk overview's owner, over-provisioned and blind-spot lists, an owner's accounts, Accounts that need attention, a resolved account's sources and a reset's hour by hour.
- **Idle load balancers** on Over-provisioning: every ALB and NLB with no traffic in 14 days (CloudWatch), what it connects to (listeners, target groups, targets and their health), its security groups, last traffic in 90 days, monthly cost, account and owner, rated high, medium or low; captured in the background with progress and Stop. The IAM policies add `elasticloadbalancing:DescribeListeners`, `DescribeTargetGroups`, `DescribeTargetHealth` and `cloudwatch:GetMetricData`.
- **Examine** beside internal sources in IPs of Interest: nmap from this computer (if installed) against one private address: common ports, service versions, reverse DNS, TLS certificate, web title, SSH and Windows names, and an operating-system hint; a proxy answering every port is said and set aside.
- **A read waiting for your yes** shows in the Background panel with its accounts and cost, and **Review and start** takes you to it.
- **Flow log coverage**: today is measured up to the newest hour each account's scan reached, labelled *As of <time> when scan was run*.
- **The 20 biggest external risks PDF** prints landscape with every column on the page; **account owners** show under each account in By account, Biggest wins and Every asset.
- **Faster report rebuilds after a read**: every view is brought up to date together, each account loaded once (each view used to reload every account).
- **Database**: flow-log slices indexed by account and end, and times compared as whole seconds so the index is used (clean-up and coverage read the whole table before).
- **Proposing a tightening works again from the console**: `POST /api/tighten` was listed twice in the console's routes, and the second entry (saving the narrowing settings) replaced the first, so a proposal sent there saved settings instead. Saving the settings is now `POST /api/tighten/prefs`. CI now runs `ruff check sg_*.py` for repeated dictionary keys and undefined names (`sg_store._stream` named `Iterable` without importing it).

## 5.68.0 - 2026-12-01

- **Common network issues, found automatically** (from the live-prd "random resets" checklist): Valkey / ElastiCache Serverless reader port 6380 blocked, Kafka (MSK IAM) client churn, STS endpoint churn, idle pooled connections reset by RDS, Config Server fetching from GitHub, servers' late resets mistaken for scans, and the Instana agent repository as expected traffic. A card on Rejected traffic gives each one's size a day, the accounts and owners, the busiest sources, and what to check and fix (Explain); **Show rows** filters the table to it. Refused rows carry a *likely* pill and the Fix dialog a **Likely cause** box. Kafka, STS and RDS resets need flow logs read with tcp-flags.
- **Report ranges are 1.5x to 6x faster**: each slice's rows are filtered and summed once per account, and ranges with the same slices in view share their sums; identical results (the 60 busiest ports now break ties by protocol and port).

## 5.67.0 - 2026-12-01

- **Approved scanners' scans are left out of Rejected traffic**: IPs of Interest, the charts, the table and *Accounts that need attention* no longer list them. **Show their scans** on the Approved scanners card lists them again, marked *approved scanner*; the table's count says how many are hidden.

## 5.66.0 - 2026-12-01

- **Background button** at the top while anything runs: the read and each report build, how far each has got, **about how long is left**, and **Stop** for each (what is built is kept; the rest waits 30 minutes, or **Resume now**). The same panel opens by itself when the page waits more than 1.5 s, naming what it waits for.
- **Report builds no longer look hung**: each account counts, and its rows are kept, as it finishes, in any order (one large account held the count at 104 of 160 for minutes), so a stop or restart loses nothing built.
- **Remediate's account list and the read's cost load at once**: these light views are built in the console in milliseconds, never queued behind a full rebuild (they sat on *Loading* for half an hour).
- **Report workers** can be raised in Settings, Performance (3 on a 32 GB, 10-core Mac, within the shared memory budget).
- **The 20 biggest external risks**, with **Export PDF** of just that list; **By account** on Over-provisioning in pages of 50.

## 5.65.0 - 2026-12-01

- **Approved scanners**: a list of accounts whose hosts scan on purpose (a security team's scanner), on Rejected traffic, or **Approve its account** beside an internal scanning source. Their internal scans show as **Approved scanner** (info), not **Internal scan** (critical), still listed with an *approved scanner* pill. Changes are kept in the database and in the Audit log.
- **How it is open**: the external exposure tables list the ports open to everyone (risky in red) and how the internet reaches the interfaces behind each open rule: IGW, an internet-facing load balancer, TGW, a VPN gateway, a firewall appliance, peering, NGW (outbound only) or no path. Reads now keep where each subnet's default route goes; until an account is read again, a host without a public IP shows as not known.
- **How it got here**: refused internet traffic says how it reached the host it was refused at, in the table, IPs of Interest and the Fix dialog.
- **Owners** on the external exposure tables and on IPs of Interest destination accounts (a clash of two functions' names showed *Owner not looked up yet*).

## 5.64.0 - 2026-12-01

- **A port no longer shows as an external scanning source**: where two flow logs with different formats write to one log group, each query now reads only its own format's lines. Before, a line in the other format was read with every field shifted (a port as the source, "OK" as the protocol). Rows already read that way are dropped on load: 89% of one account's rows, which also made its reports slow and heavy to build.
- **Flow log coverage on the Overview**: each account's share of every day read and the hours that failed, gaps first (7, 14, 30 or 90 days).
- **Account owners**: the most junior person an account's tags name (Platform Custodian first, Linked Executive last), shown under internal scanning sources on IPs of Interest and beside each destination account. The Accounts tab fills the owner in once the tags are looked up.
- **Report ranges share one pass over the whole read**: 30% to 8x faster, identical results.
- **An account being read keeps its last reports until the read ends**, then they are built once (a large account's reports were rebuilt every ten minutes while its slices landed).
- **Rejected traffic no longer flickers** while reports build: drawn again only when its figures change, never blanked first.
- A flow-log source that is not an address ("-") no longer breaks every report of its account.
- Reads say TB **scanned in AWS (not downloaded)**.

## 5.63.0 - 2026-12-01

- **Report builds 3 to 4 times faster on large accounts** (46 s to 12 s), with identical results checked against 5.62.0 on real accounts.
- **Review pages** work out rules, fit, PrivateLink, drift and labels once for all six ranges, and send them to the page once.
- **Background reports** load each account once for all eight views, not eight times.
- **Light loads**: each saved slice keeps a copy without its traffic rows, so loads that need no traffic take milliseconds (2.3 s for a large account). Older slices get the copy in small batches in the background.
- **Plans, group detail and reset detail** load only the rows of their date range, not the year's.
- **Review pages, rule verdicts and report builds run in processes of their own**, within one memory and CPU budget: a second heavy process starts only while memory is free and the processors are not busy. The same report is never built twice at once.
- **Pricing** works at most 10 regions at once (was 48 threads).
- **Lighter polling**: running queries are checked without downloading partial results, an unused bytes column is no longer downloaded, pages stop refreshing while their tab is hidden, and the console answers repeated polls from its last answer until something changes.
- Smaller: the reset summary is no longer quadratic, address checks are cached, address labels are a look-up per prefix length, every group's rules come in one query, and proposing a remediation reuses the plan already built.

## 5.62.0 - 2026-11-30

- **A read of many accounts can no longer take over the Mac** (it filled 29 GB of memory and swap and the Mac had to be restarted):
  - each read process drops the rows it has saved, so it holds a dozen slices' rows, not a week of an account's;
  - at most 2 accounts are read at once on a 32 GB Mac (was 8), and a second one starts only while macOS reports memory to spare; pricing works 6 accounts at a time (was 24);
  - a restart (the console's or the Mac's) no longer carries on a read by itself: press Read all to carry on (hours read are not read again), or turn on **Carry on reads after a restart** in Settings, Data use.
- **Stop everything** button at the top of every tab while anything is read or priced: stops every read and its processes, keeps what was read, and holds the scheduled read for 12 hours.
- **Read flow logs only on Wi-Fi is on by default**, and moving to a phone hotspot now stops a read already running. The Data use help no longer says a read is a few MB an account: it downloads every query's results and can be gigabytes.
- **Reads use a fraction of the memory**: a read process, and pricing a read, no longer load the flow-log rows the account already has saved (a read only adds slices, and saved slices are never written again). Each held most of a gigabyte, up to 20 GB across the console, and pushed the Mac into swap; pricing loaded them inside the console, which took 25 s to answer while it did.
- **Kafka replies are no longer internal scans**: an Amazon MSK broker (found by its interface's description, in any account read) refused only on clients' high ports gets a low **Kafka replies** verdict and loses the *scanning* mark. New reads also count traffic from a Kafka port (9092 to 9098) without SYN as replies.
- **PrivateLink endpoint** pill on refused traffic whose destination is a PrivateLink (VPC) endpoint, in the refused table and on IPs of Interest: a different risk from reaching a host.
- **The console stays responsive while many accounts are read**: each account's flow-log read runs in a process of its own.  At most 8 read at once (fewer on a small Mac): 24 at once filled the memory and swap, and the database stalled. Read inside the console, 24 accounts' query results held its single interpreter lock and a page took a minute or never loaded; reads also use more than one core now. A restart stops the read processes, and the next start carries on.

## 5.61.0 - 2026-11-30

- **IPs of Interest: Scanning Assets** shows the destination accounts (the source's own account marked *own*), a **self to self** or **cross-account** pill on internal sources, and two port columns: **Ports tried** (every port on every address) and **Distinct ports tried**.
- **Review pages never load blank**: a large account's review (up to a minute or more the first time) is built in the background with a "Building the review…" page that opens it when ready; it is kept, so opening it again is instant until the account is read again. Building is about a quarter faster.
- **Outbound View fixes** loads in under a second (it was up to a minute on large accounts) and is kept until the account is read again.
- **Risk overview bubble charts** scale to the values shown, not from 1 and $10, with 2 and 5 lines between powers of ten.

## 5.60.0 - 2026-11-27

- **Remediate opens on its own page and goes straight to what to fix**: a "Start here" list names the groups to remediate first (critical, then open to the internet, then the biggest cut), says why for each, and has View details and Propose this group. A guide below explains the page step by step. Back returns to where it was opened.
- **View details on every security group** (IPv4 exposure rows, the Remediate group table, the Security groups tab): a full audit popup with every source let in, the rules now and after, the new ranges and who is in them, connections over time, the interfaces it protects, CloudTrail changes, sources refused at its interfaces, and advice; Export PDF and Explain.
- **Details and History open as popups**, not expanded rows. The critical "open to the whole internet" card is at the top of the plan.
- Tables and charts now say what they show and what to look at first. In the IP lookup, "Answered us" is now "Replied to us" (traffic it sent back on connections our hosts opened), with every column explained.

- **Connection resets: View details** on each source: what the pattern suggests, resets an hour, an hour-by-hour audit trail (resets by each side, connections accepted and refused, ports, what it reached), where it was reset with the security groups, its ports, and the CloudTrail changes to those groups in the window; Export PDF and Explain.
- **Rejected traffic charts: Sources or Flows**, with Explain: distinct addresses refused, or every refused connection attempt.
- **Remediated** now means a security group rule removed or narrowed (CloudTrail, group by group); a deleted asset or traffic seen later is not counted.
- **Biggest rules to tighten** give numbers: sources seen, flows, addresses allowed, the ranges to keep and the addresses cut.
- **Chart scales** are round numbers (0, 2, 4, 6, 8, not 0, 0, 1, 1); a week or less shows hours on the time axis.
- **Back works in Accounts**: each account and owner opened is its own address.
- **View fixes** (and every dialog) opens from any tab; it used to freeze the page outside the Rejected traffic tab.
- Outbound tables no longer squeeze group names: the asset list wraps under the interface count.

## 5.59.0 - 2026-11-27

- **Outbound: View fixes** per account (Outbound tab, the account's Outbound section and its next 5): every too-wide rule by security group, the assets using it, the rule today, why it is bad, what it should be (from outbound flow logs when read) and the commands; Export PDF. Figures read "N of M rules" with why they are too wide and how many are AWS's allow-all default.
- **Resolve rejected traffic**: Export PDF; top 10 in every panel. The account owner's name shows on refused sources.
- **Remediate** no longer picks the first account: blank until one is chosen.
- **Support**: database version, size, CPU, memory and disk use; the console's CPU, memory and threads; Copy to clipboard in the activity log.
- **Faster under load**: AWS clients created about 5× faster (one shared botocore loader), the audit check cached until the trail changes, schema set up once per version (fixes a deadlock at restart), longer database connect timeout. A confirmed read of every account carries on after a restart without asking again.
- IPs of interest lists stay open across redraws.
- **Charts read on their own**: volumes up the side (five gridlines) and dates or hours along the bottom on every time chart; whole numbers once a figure reaches 100 (1,529B, not 1529.0B), no trailing .0.
- **Most remediated accounts over time** at the top of Over-provisioning: never-seen IP addresses each account removed per period, coloured by account, and the ranking with peak → now; also in each owner's view.
- **Owner view**: "Their next 20" with a 20 / 50 / 100 / 200 picker and Explain; the peer chart is titled and captioned (risk points of every owner under the same tag, rank shown); a **Next items** column says which numbered items sit in each account.
- **View account** sets the search box and Matching accounts to that account and clears Matching owners, so the filter agrees with the page.

## 5.58.0 - 2026-11-26

- **Support tab**: health checks (version, database, audit, sign-in, network, reads, schedule, reports, service, disk, recent errors, log) each with what to do; **Copy summary**; a **support bundle** (zip) with secrets taken out.
- **Activity log**: every action, read, scheduled read, network change, slow page answer and error (with tracebacks, including background threads that die), with filters and details; kept in `journal.jsonl`, rotated at 2 MB.
- **CLI**: `sg_console.py doctor` (the health checks) and `sg_console.py support [--out]` (the bundle); troubleshooting guide.
- **Flow logs in S3**: read through Athena (one organisation table with partition projection, Parquet or text); S3 from when its flow log was created and CloudWatch Logs before, never both; Settings card with the table SQL and **Test and save**; architecture guide (`docs/flow-logs-s3.md`).
- Risk overview and Accounts load about 1.2 s faster (every account's mode in one query).

## 5.57.0 - 2026-11-26

- **Outbound tab**: every outbound rule leaving the account by risk class (internet, SaaS and partners, on-premises, other AWS accounts), too-wide rules flagged (all protocols, port ranges, more addresses than needed); the default all-traffic rule hidden unless asked for; the same account picker as Rejected traffic; also on each account.
- **Connection resets**: counted from flow-log TCP flags in the same read; per account a chart, load balancers and the sources reset most, with **Block** (a network ACL deny, audited, undoable) for threat-list and scanning sources; CloudWatch load balancer reset counts on request.
- **Accounts**: "Your next 5" / "Their next 5", numbered and coloured to match the table rows.
- **SSO behind Zscaler**: Sign in and Renew check Zscaler is on first; **Reset sign-in network** clears stale connections.
- **Data use** (Settings): read flow logs only on Wi-Fi (waits while on a phone hotspot); a restarted read of many accounts keeps the prices already worked out instead of pricing every account again.
- Demo data includes outbound rules and connection resets.

## 5.56.0 - 2026-11-25

- **Read more from an account**: the account view reads its flow logs for the last 24 hours, 7, 30 or 90 days (priced first, Read or Stop), then refreshes its figures; the Fix dialog's short-history warning points to it.
- **Risk points explained**: "Where its risk points come from" shows each kind's points (critical 100, high 10, medium 1) and the total.
- **Database and computer, now** (Settings): database size, rows and storage of each table, connections, cache hit rate, uptime; the database container's CPU, memory, disk and network; the console's memory, CPU and the computer's load. Refreshes every 15 seconds.
- **Buttons**: Sign out and Review look like every other button.

## 5.55.0 - 2026-11-25

- **Spend in search**: the Accounts search lists accounts and owners with their monthly spend, biggest first; an owner's accounts table shows spend a month.
- **Bookmarkable tabs**: each tab sets the address (`#refused`, `#accounts/<id>`), so tabs and accounts can be bookmarked and the back button works.
- **PDF per panel**: every panel has a PDF button that prints just that panel.
- **Fix before and after**: counts security groups in use (on an interface) and says how many more are in the account on no interface; exposure rows that drop to zero say "not needed".

## 5.54.0 - 2026-11-25

- **Faster pages**: reports answer at once from the rows kept and are refreshed behind the page; the Accounts
  tab no longer waits for a rebuild after the console restarts (27 s to about 1 s).
- **Rules that let in internet addresses** (Accounts): each shows the sources it let in and when last used,
  the sources refused at the same group and port in the last 24 hours, and its never-seen internet addresses.
- **Never-seen addresses show their share of the rule**, e.g. 16.8M (100%).

## 5.53.0 - 2026-11-25

- **Rejected traffic: Read the last 24 hours now**: reads the newest flow logs for the account filtered (or every
  chosen account) from that page. Priced first, read on a yes, then the page refreshes.
- **Risk by owner** opens on the Product Head tag by default, on Risk overview and the Accounts tab.

## 5.52.0 - 2026-11-25

- **Fix from the Accounts tab, in place**: "Fix these now" and each rule's "Narrow it…" / "Rule not needed:
  remove it…" open a window listing every rule, what it becomes and the evidence. Untick any to keep, propose
  with a reason, then (two-person approval off) preview and apply to AWS without leaving the page. It warns
  when fewer than 7 days of flow logs were read.
- **Plain words** for what to do with each rule, one button per rule.

## 5.51.0 - 2026-11-25

- **Accounts search**: one search box fills two dropdowns, the matching accounts and the matching owners; choose
  from either. Typing works before the figures have loaded and while they rebuild (the search box shared its id
  with the audit trail's, so typing went nowhere).
- **Memory**: an account's flow logs are read from the database a few slices at a time and every repeated
  address, interface and port is held once: the busiest account (14.7 million rows) went from 6.4 GB to 1.9 GB.
- **Scanning Assets**: clicking an address opens its details instead of filtering the page; Show all clears a
  filter; the PDF lists each source's first five addresses; the View IPs arrow draws properly.

## 5.50.0 - 2026-11-25

- **Accounts tab**: type part of an account name or number, or a person's name; matching accounts and owners
  (from any person tag: Linked HOD, Product Head, Platform Custodian …) are listed side by side. An account
  shows its risk against every account and its owner's, what to do in order, rules open to the internet,
  rules to tighten and scanning sources; an owner shows their rank among owners and where to focus. PDF export.
- **Settings tab**: version and newest release, repository and author; scheduled reads (a time missed while the
  Mac slept runs once on waking); narrowing settings and the default apply strategy; report workers; approvals
  and always running; database connection (test and save); data folder and Back up now.
- **Three ways to apply**: add first then swap (removing the rule with the fewest flow-log hits first), a
  temporary bridge rule, or remove first; in the console and `sg_db.py apply --strategy`. Apply adds before
  it removes and refuses a group that would go over the rule limit.
- **Narrowing**: console suggestions share each group's rule budget as `plan` does; 100.64.0.0/10 (EKS pods)
  merges like private ranges.
- **Rejected traffic**: IPs of Interest: Scanning Assets (top 50 to 1,000, with the IPs tried, PDF export);
  the source of a rejection at a glance (account, host, OS, launch time, other accounts, scans), a host is its
  account plus address, data-centre sources named; one source to PDF; last scanned on the chart.
- **Lighter on the Mac**: report rebuilds use at most a quarter of the cores and one worker per 6 GB, one at a
  time at low priority, and a format change rebuilds only that report. A read of many accounts survives a
  console restart (priced again; spending still asks).

## 5.49.0 - 2026-11-25

- **Scheduled reads**: the console reads every chosen account's new flow logs by itself, by default once a day
  at 08:00 (up to six times a day, editable or off on the Overview), without asking when it costs at most the
  limit set. It waits for a valid AWS sign-in and catches up within six hours.
- **Rejected traffic: accounts that need attention**, sorted by most rejections, change on the day before, or
  worst verdicts, with a Resolve button each; the account filter is a type-to-filter list beside Search;
  the chart is a rolling window with time labels; export the insights and graphs, or the accounts, to PDF.
  Rejected traffic now sits after Remediate.
- **No empty page after an upgrade**: report rows from the previous version are shown while they are rebuilt.
  The page shows build progress and any account that failed, with its error and Try again; the log records
  each build, failure and slow account.

## 5.23.0 - 2026-11-24

- **Rules are tightened on whatever was read; you decide when to act.** A rule was not narrowed or called
  unused until 30 days of flow logs had been read. Now one day is enough. Anything that runs less often (a
  monthly job, a DR test) is refused after the change, shows on **Rejected traffic**, and **Propose allowing**
  opens it again. Remediate says so beside the days read. One account, with its cut hours read again: IPv4
  addresses let in go from 168M to 183, 14 rules narrowed and 6 removed.
- Slices that hit 10,000 rows are split down to one minute (some VPCs are still over 10,000 rows in four).

## 5.22.0 - 2026-11-24

- **Busy VPCs can now be tightened.** A slice that hit Logs Insights' 10,000 row limit was split only down to
  an hour and then kept cut, and a rule with cut hours is never tightened, since sources could be missing. An
  hour of a busy EKS VPC is well over 10,000 rows (five minutes of one was 4,588), so 2,223 of 6,495 slices,
  in 112 of 158 accounts, were cut and their rules left as they were. Slices are now split down to a few
  minutes. The next read of an account reads its cut hours again in shorter slices and replaces them (only
  those hours are charged again, at about the same bytes), and starts that region at the shorter length.
- **Remediate says why a rule is left alone**: cut at 10,000 rows (read again to fix) is no longer counted as
  "too little evidence".

## 5.21.1 - 2026-11-24

- **Stop works at once while many accounts are being priced.** It did nothing visible until every account
  already being priced (24 at a time, each walking its regions) had finished, and those were then still offered
  to read. Now the read stops straight away, the accounts not yet priced are marked not read, regions not yet
  started are skipped, and nothing priced after Stop is offered. Pricing reads no flow logs, so nothing was spent.
- **Remediate: find an account** by name or number in a box beside the account list.
- **Remediate opens an account about twice as fast**: working out who owns the never-seen addresses a rule
  lets in now looks only at the address ranges each named network overlaps. The plan is unchanged.

## 5.21.0 - 2026-11-24

- **Back up the database**: `python sg_store.py backup` dumps everything (every schema, the audit trail
  included) to `~/.sg-tightener/backups/` with pg_dump, run inside the container so the Mac needs no PostgreSQL
  tools. Each file is private (0600), read back before it counts, and only the newest 14 are kept (`--keep`,
  `--dir`). `python sg_store.py restore FILE --yes` puts one back in a single transaction and checks the
  audit trail's hash chain.

## 5.20.1 - 2026-11-24

- **The read cost keeps up with the clock.** Each account's estimate of what is not yet read was kept until
  that account was read again, so hours that passed since were left out and the cost read low. It is now
  rebuilt every hour in the background (the page still answers at once).

## 5.20.0 - 2026-11-24

- **Everything is kept in PostgreSQL.** Security groups, the audit trail, flow-log reads, the address lists and
  every cache moved from files (SQLite `sg.db`, `review/*.json.gz`, JSON state) into one database.
  `python sg_store.py setup` starts it in Docker on 127.0.0.1 only (colima on a Mac); `SG_TIGHTENER_PG_DSN`
  names one you run. `python sg_store.py migrate` copies an earlier version's files exactly, checks the audit
  chain, and moves the originals aside. `install.sh` does both.
- **Flow-log reads are kept 12 months**; older ones are deleted as accounts are read (or `sg_store.py prune`).
  The audit trail and change requests are kept for good, since each audit entry's hash covers the one before.
- **Start the database from the console.** When it is not running the console still opens and shows a
  **Start the database** button, which starts colima if Docker's engine is stopped and then the container
  (`python sg_store.py start` from a terminal).
- The console's state behind every tab loads in about a tenth of a second instead of seconds.

## 5.19.12 - 2026-11-24

- **The five biggest external risks read at a glance.** Each rule says how many IP addresses used it, flags
  rules open to everyone that only your own network uses (restrict them to your VPC or private ranges), and puts
  what to do on its own line instead of off the edge of the table.

## 5.19.11 - 2026-11-24

- **Largest external exposure, on Over-provisioning.** A table of the accounts that let the most of the public
  internet in, worst first: rules open to everyone on a remote admin, database, Windows or container port,
  external findings, known-bad sources getting in, rules open to everyone, and the never-seen public IP addresses
  let in (anyone's AWS, SaaS and partners, every other network). Open an account for its five worst rules.
- **The five biggest external risks**: the individual rules, across every account, that expose the most to the
  internet, with who used them, the assets they reach and what to do (tighten to, remove or restrict).
- **Pick how far back to read inside the cost box**, beside the data not yet read and its estimated AWS cost.
  The box says plainly that only hours never read before are read and charged.

## 5.19.10 - 2026-11-24

- **Every console page about four times faster on a Mac.** The background console ran as a macOS
  "background" job, which keeps it on the slowest cores and throttles its disk. It now runs at normal priority
  (run `sg_console.py install` again to pick this up). Remediate opens an account in about 5 seconds instead of
  about 20, and the state behind every tab loads in under half a second instead of about 4.
- **Remediate builds about twice as fast**: each flow's IP address is parsed once, not once per rule.
- The read cost box shows the Logs Insights price unrounded (US$0.005 per GB, not US$0.01).

## 5.19.9 - 2026-11-24

- **The AWS cost of a read is shown beside Read all.** Before you start, the console shows the data the read
  will scan and its estimated CloudWatch Logs Insights charge for the chosen look-back, and what has been spent
  on reads so far. The confirm step repeats the charge, and progress shows what has been spent of it.
- **Reads look back 7 days by default**, not 30: about a quarter of the cost. Choose 30 days when you need
  rules marked unused or to tighten (that needs 30 days of evidence).
- **"IP addresses", never just "addresses"**, everywhere in the console and reports.
- **Tabs open faster.** The IP intelligence data loads about three times faster in every report process,
  Remediate plans are kept until the account's read or groups change, and the Risk overview, Over-provisioning,
  Rejected traffic and cost rows are built in the background when the console starts and after each OU read.

## 5.19.8 - 2026-11-24

- **Pricing an OU read is several times faster.** Each account's sign-in (fetching its SSO role credentials)
  ran one after another under a single lock, and every account also signed in again as the console identity:
  the progress sat at "0 of N accounts" while they queued. Accounts now sign in in parallel, and each
  account's read cache is loaded once instead of twice.

## 5.19.7 - 2026-11-24

- **Fixed a memory leak when reading an OU.** Every account waiting for its flow-log read to be confirmed kept
  its whole read cache in memory: across an OU that reached 16 GB. Each account's cache is now loaded only
  while it is being read.
- **Risk overview, Over-provisioning, Rejected traffic and Remediate answer at once during an OU read.** An
  account read since its row was built shows its last row, and the rows are rebuilt in the background (at most
  every ten minutes) instead of the page waiting for every account to be built again.

## 5.19.6 - 2026-11-24

- **Risk overview splits risk into Overall, External, SaaS and Internal.** Where to focus scores one kind at a
  time: from the internet (scanners let in, open risky ports, threat lists, never-seen internet addresses,
  probing), from SaaS and partner networks, or inside your network (private and AWS addresses, rules to tighten,
  blind spots). Needs attention items are split by where their source sits.
- **New Risk by owner chart**, its own card under Where to focus: one bubble per owner, grouped by any AWS
  Organizations account tag (picked on the page and remembered; by default a tag naming an owner, else the one
  that splits the accounts into the most readable groups). A table under it gives every owner's Overall,
  External, SaaS and Internal risk points side by side.
- Every Organizations tag of each account is now read, not only tags named like "owner": owners showed as
  "No owner tag" in organisations that tag accounts with, say, a head of department or a custodian.
- **Read all answers at once.** It used to load every account's cached read before replying, which could take
  minutes on a large OU; that now happens as each account is prepared.
- Two page loads of the same report no longer build it twice.

## 5.19.5 - 2026-11-23

- **Reading an OU is about six times faster**: 24 accounts at once (was 8), each reading 8 slices at once (was 4).
- **An OU read does the last day of every account first**, then goes further back, so every report fills in
  within the first part of the read instead of account by account.
- **Reading an OU again keeps to the regions with flow logs** an earlier read found, instead of every region of
  every account.
- **The Mac stays awake while an OU is read**: sleep dropped every query and let the SSO session run out.
- **An account whose flow-log group is younger than the look back is read, not failed.** A slice before the log
  group existed, or past its retention, now counts as empty instead of stopping that account's read.
- **Risk overview, Over-provisioning and Rejected traffic load in seconds across a whole OU.** Each account's
  row is built in parallel processes, kept on disk until that account's read changes, and an account being read
  right now keeps its last row: before, a page could take over fifteen minutes during an OU read.
- Remediate's account list says **Loading accounts…** while it loads instead of showing an empty box.
- **Remediate's account list loads in seconds** across an OU, from the same per-account cache (was over four minutes).
- Rejected traffic's coverage note lists only the accounts read below 90%, in one line with the list folded away.
- **Where to focus shows accounts when owners are not known.** A failed owner lookup (not signed in to the
  management account) no longer marks every account "No owner tag"; it is said on the page and tried again later.

## 5.19.4 - 2026-11-23

- The Overview's **Differs from AWS** column is now **Changed outside tool**: rules someone changed directly in
  AWS. Select the count to open the region and keep what AWS holds or put it back.

## 5.19.3 - 2026-11-23

- **Flow logs in a custom format with only `pkt-srcaddr`/`pkt-dstaddr` are read.** The console and `sg_review.py`
  skipped them as having no source and target address, so every summary page said no flow logs had been read and
  Remediate listed those accounts as having none. Read the accounts again to fill the reports.
- **Always running switch drawn properly again**: since 5.19.0 the checkbox styling shrank it, so its knob covered the
  first letter of the label.

## 5.19.2 - 2026-11-23

- **Overview hides regions with no security group in use** (nothing there is attached to a network interface),
  with **Show them** to bring them back. The accounts tile counts accounts with groups in use.
- **Overview sorted by relevance**: changes waiting first, then most assets, rules and groups.
- **To apply** is now **Differs from AWS**: it counts rules where AWS no longer matches what is saved, usually
  changed in AWS outside this tool (not change requests). Select the count to open the region, then keep what
  AWS holds or put it back.

## 5.19.1 - 2026-11-23

- **How far back defaults to 30 days** when reading accounts in the console (it was 1 day).
- Each account's **Review and tighten** is now **Remediate** (into the Remediate tab), with **Review** beside it.

## 5.19.0 - 2026-11-23

- **Remediate an account.** A new **Remediate** tab: pick an account and a look back (1 month, **3 months**, 6
  months, 1 year) and the flow logs decide what every security group should let in. It leads with the account
  **before and after** (security groups, IPv4 addresses let in, ports open) and **where the traffic comes from**
  (your VPCs, data centre / on-prem, AWS, SaaS and partners, other internet) as a percentage. The groups that change
  are one click away, each with its old and new addresses, its traffic mix, and its old rule beside its new rule.
  Untick anything sensitive and **Propose this remediation**: one rule request per region, one merge request per
  merge. The approver only approves. If something is refused after it is applied, **Rejected traffic** has
  **Propose allowing** to open it again.
- **Groups are merged by default.** Groups in the same VPC that, once tightened, let in nearly the same traffic (at
  most 256 more private addresses, or one more non-risky port from sources they already allow; never a public
  address or everyone) become one: the target gains the rules, the members' interfaces move onto it, the emptied
  groups stay on no interface. Each merge can be unticked; unticking a member drops its merge. Auto scaling, EKS, ECS
  and AWS-managed interfaces are never moved. Each move is undone from the interface's History.
- **Accounts without flow logs are hidden** on Remediate by default, with how many have none (turn them on, to
  CloudWatch Logs) and how many are not read yet (read 90 days).
- **Over-provisioning opens with a chart over time**, by source type or by where it comes from, with the total now and
  its change. When accounts have been read for their groups but no flow logs, it says so and what to do.
- Over-provisioning's **Reduce** is now **Remediate**, into the new tab. **Reconcile with AWS** is renamed **Refresh
  from AWS**, with a tooltip saying what it does.
- **Rejected traffic opens with a line chart**: distinct addresses refused over time, one line per kind of source,
  following the account and time filters.
- **Every time is in your own time zone**, not UTC. The sign-in shows how long is left, in red under an hour, and
  **Renew** signs in again on AWS's page without signing out (reads carry on).
- **Controls restyled throughout**: link buttons centred like the rest, checkboxes in the accent colour, row actions
  together; the Overview tiles in colour (amber when something waits, red if the audit chain is broken). Risk
  overview, Over-provisioning and Rejected traffic say plainly when no flow logs have been read and what to do.
- The Overview's **Review and tighten** is now **Remediate** (into the new tab), with **Review** beside it.
- New `sg_remediate.py`; `/api/flow-accounts`, `/api/remediation`, `/api/remediate`, `/api/merge-apply`.

## 5.18.0 - 2026-11-23

- **Tighten an account, not a rule at a time.** The Security groups tab opens with **Tighten this account**: from the
  account's flow logs, every inbound rule's verdict (narrow the sources, narrow the ports, remove as unused, keep,
  decide, or not enough evidence), the **rule now** beside the **new rule**, and what it takes away in addresses and
  ports. **Propose the whole plan** sends it as one change request (old rule removed, new ones added, the reason
  written for you); **Propose** on a group or a rule sends just that. New `/api/verdicts` and `/api/tighten`.
- Groups are one row each, worst first, with **Details** to open their rules.
- **Pages of 50 rows** for every long table: accounts, groups, assets, audit trail, rejected traffic, risk by account.
- **Every control restyled**: one height, custom select arrow, focus rings, small buttons in tables, a clearer Stop.
- **Faster reads**: an account's regions are read at once (8 at a time) and 8 accounts at a time, up from 4 and one.

## 5.17.0 - 2026-11-23

- **Where to focus, by owner and by account.** The Risk overview opens with a bubble chart: up = risk
  points (100 per critical dimension, 10 per high, 1 per medium), right = monthly spend, size = accounts
  owned (or interfaces), colour = the worst account, both scales logarithmic. The shaded **Start here**
  corner (a critical risk, above the middle spend) is labelled and listed under the chart with
  **Review and tighten** or **Their accounts**. Owners come from each account's owner tag in
  Organizations (looked up in the background, kept a day); spend from Cost Explorer (kept a day).

## 5.16.1 - 2026-11-23

- **One role, changed in one place.** Read your accounts shows **Role in every account** at the top:
  pick another role and **Use this role in all accounts** switches every chosen account at once. The
  per-account Role column is gone.

## 5.16.0 - 2026-11-23

- **Reading an OU reads only accounts that spend.** By default only accounts that spent over US$100 in
  the last 30 days are read; change it next to **Read all** (0 reads every one). Spend comes from one
  Cost Explorer call in the management account (credits and refunds left out, kept a day); without it
  each account is asked for its own, and one whose spend cannot be read is read anyway. Skipped accounts
  are counted and each says what it spent.
- **Time left.** Pricing and reading an OU show the time left, worked out from the pace so far.
- **Groups on no interface are left out.** The Overview counts only security groups in use (and says how
  many were left out), a read says so per region, and the Security groups tab hides them unless asked.
  The review and over-provisioning already ignored them.

## 5.15.0 - 2026-11-23

- **Read a whole OU from the console.** Choose accounts **By OU**: tick an OU (PROD, say) and every
  account in it and the OUs under it is chosen; **By account** lists them with a filter. The OUs are read
  with your role in the management account (SSO) or with the profile (keys), and kept for a day.
- **One role for every account**, instead of one per account. With SSO, the roles you have are looked up
  in a few accounts (read-only first), so a large organisation lists fast; an account without the role
  is reported when it is read.
- **Read all N accounts, one price.** Security groups for every account first (4 at a time), then one
  total for their flow logs before anything is spent, then one click reads them all with progress and
  **Stop**. Accounts with nothing to read or that failed are counted; **Show them** lists the failures.
- **Sign in with keys on this computer** as well as the access portal: a profile or access key in
  `~/.aws`, assuming one role (OrganizationAccountAccessRole unless you choose another) in the other
  accounts. The access portal is now picked from the portals in `~/.aws/config`, with **Add a portal…**.
- Fixed: several accounts read at once no longer fail with `database is locked` when the database is new;
  the account that names who acts is the first chosen one the role works in.

## 5.14.0 - 2026-11-23

- **No token to open the console.** It opens at `http://127.0.0.1:8765/`; AWS SSO (or the profile it
  runs as) is the sign-in. Old bookmarks ending in `?token=…` still work. Other web pages still cannot
  use it: every change needs a key only the console's own page holds (in a header, with a JSON body),
  `/api/` requests the browser marks as cross-site or with a foreign `Origin` are refused, and the
  `Host` check against DNS rebinding stays.
- **Loading animations.** A bar along the top while anything loads, and a spinner on every "Loading…"
  and "Reading…" message and on account reads in progress.
- **SSO account list with many accounts.** Listing roles no longer fails with
  `TooManyRequestsException`: adaptive retries, fewer parallel calls, a gentler second pass, roles
  remembered from before, and **Try again** for any account AWS still turns away.

## 5.13.0 - 2026-11-23

- Console **Over-provisioning** tab for leaders: over-provisioned addresses by account and by asset,
  rated red, amber or green, and whether they are coming down.
- **Over-exposure per asset**: for every network interface, the addresses its security groups let
  reach it that were never seen in the flow logs (IPv4, all its groups together). **Green** up to 256
  (a /24), **amber** up to 65,536 (a /16), **red** above that or open to the internet on a remote
  admin, database, Windows or container port. An account is red if any asset is red.
- **KPIs**: never-seen addresses allowed in and the change over the window, assets right-sized (green)
  against a 90% target, red and amber assets and their change, average over-exposure per asset and the
  worst asset, accounts green, assets to fix to reach the target, and rules to tighten.
- **Assets by rating over time**, a **by-account** table (rating, red/amber/green split, right-sized
  share against the target, over-provisioned now, change and trend, average per asset, worst asset,
  and **Reduce**, which opens the account's Tighten panel), **biggest wins** (rules ranked by
  never-seen addresses times the assets they reach), and **every asset**, filtered by account, rating
  and text.
- `sg_review.build(..., assets=True)` adds the per-asset rows; `GET /api/macro` now carries them and
  the thresholds.

## 5.12.0 - 2026-11-22

- Console **Risk overview** tab: every account `sg_review.py` has read, side by side, for one time
  window (24 hours to a year).
- **Headline tiles** across all accounts: critical items, high-risk sources let in, rules open to the
  internet on risky ports, outbound calls to threat lists, never-seen addresses allowed in, rules to
  tighten or remove, and high-risk probing that was refused.
- **Risk by account** heatmap: eight risk dimensions per account (needs attention, high-risk let in,
  open to the internet on risky ports, outbound to threat lists, never-seen addresses allowed, rules to
  tighten, probing, blind spots), coloured green to red, with a risk score, worst account first, and
  each account's mode.
- **Over-provisioned by owner**: the never-seen addresses the rules allow, split by who owns them
  (internal, data centre and other private, AWS, SaaS and partners, other networks), or by source type
  (secure access, SaaS and big tech, ISP and business), for all accounts together and per account, by
  size or by share.
- **Over-provisioned over time** and **high-risk probing over time**, summed across the accounts.
- **Open to the internet by port class** with every risky open rule, **high-risk sources let in**,
  the **biggest rules to tighten** across accounts, and **blind spots** (coverage gaps, groups without
  flow logs, under a week of evidence, accounts in the console never read).
- `GET /api/macro?range=` returns the same per account, cached until an account is read again.

## 5.11.0 - 2026-11-22

- Refused timeline: a **counter** of refused addresses in the window or zoomed period, split into High
  risk, Other external, Yours, and AWS and SaaS (select a box to list them), and a **red line** of the
  high-risk sources per period.
- **High risk**: any source scanning ports (10 or more ports, or 5 or more addresses), known scanners,
  threat lists and Tor or VPN exits get a red High risk pill saying why.
- **Drag across the refused graph to zoom** into a period; the counter, the table and Extract rule
  follow, and **Zoom out** goes back.
- **Extract rule as a four-step process** (Period, Sources, Rules, Apply), with **Tick every source
  that is not high risk or external**. High-risk and external sources always start unticked and
  cannot simply be ticked: each needs a reason, and a high-risk one also needs `add high risk` typed.
  The reason goes into the command's `--reason`, the console change request and the JSON.

## 5.10.0 - 2026-11-22

- Review page, Where traffic comes from: **Look up ports** under each row's ports lists what every
  port is commonly used for and its class (⚠ on remote admin, database, Windows and container
  ports); hover a port for the same, and **Find** matches service names (`postgres`, `smb`).

- Console sign-in: **Open the AWS sign-in page again** is now a button, next to a new **Copy sign-in
  link** button, with a hint for company sign-in pages that say "you cannot access this right now"
  after a network or VPN (for example Zscaler) change: paste the link into a private window.
- README and `docs/console.md` show the sign-in, code, account picker, read and signed-in overview
  screens.

## 5.9.0 - 2026-11-22

- **Sign in with AWS SSO in the console.** The Overview has **AWS sign-in**: the
  access portal address and region (read from `~/.aws/config` when there), then
  IAM Identity Center's device sign-in in a new tab. No AWS CLI is needed, and a
  token from `aws sso login` for the same portal is used. Every account the
  sign-in can use is listed with its roles, read-only roles first; the accounts
  chosen and a role in each are what the console acts in (`sg_sso.py`). The
  token is cached `0600`; role credentials stay in memory. **Sign out** ends it.
- **Read an account from the page.** **Read** puts the account's security groups
  and interfaces into the database (every enabled region, or a list), works out
  the flow logs to read and shows the cost before anything is spent; **Read flow
  logs** reads them with a progress bar and **Stop**. Then **Review and tighten**.
- **Always running.** `sg_console.py install` / `uninstall` and an **Always
  running** switch on the page: a launchd agent (macOS) or systemd user service
  (Linux) that starts at login and restarts the console if it stops. A console
  started by hand hands over to it at the same address. `sg_console.py open`
  opens the console. On macOS, a copy in Desktop, Documents, Downloads or iCloud
  Drive (which background programs cannot read) is copied with its packages to
  `~/.sg-tightener/app` and run from there.
- The console's address keeps its token across restarts
  (`~/.sg-tightener/console-token`), so a bookmark works; `serve --new-token`
  replaces it. The cookie lasts 30 days. `serve` opens the browser.
- `sg_review.run_read` takes a `progress` callback.

## 5.8.1 - 2026-11-22

- **The over-provisioned graph is a stacked timeline by default.** Each bar is
  the number of never-seen addresses allowed in at that time, stacked by who they
  belong to (internal, data centre and private, AWS, SaaS, other), with the total
  dashed on top, the refused sources as a line on the right scale and the Tighten
  panel's After bar at the end. **Scale** switches back to one line each on a log
  scale.
- The blog post has no section breaks and opens section 2 with the stacked graph.

## 5.8.0 - 2026-11-22

- **Over-provisioning by type and owner, over time.** The over-provisioned
  graph gains **Colour by**: kind, source type or network. By network, each
  never-seen address is attributed once: your VPCs, your other accounts' VPCs,
  the routes behind each VPN and your named ranges first, then private space
  no VPC or named range uses, each AWS service and region, each SaaS provider
  and each AS. The biggest three of each kind are named and the rest summed per
  kind. Each window's series carry `over_by_net` and `over_by_group`.
- "N more networks (kind)" replaces "N more External: other networks networks".
- The blog post and guide show the over-provisioning graph by network.

## 5.7.1 - 2026-11-22

Five bugs found testing 5.7.0, each with a regression test:

- **A range in several accounts was named for whichever was read first.** Every
  default VPC is 172.31.0.0/16, so a source there was pinned on one account. A
  range shared by several accounts is now named "One of N accounts (...)".
- **Your names file and `--onprem` lost to automatic account naming** on the
  same range. Every range you name (`--internal`, `--onprem`, VPN routes, the
  names file) now wins.
- **`forget` left the account in `vpcs.json`**, so it kept naming sources in
  other reviews. It is now removed, and entries for reads deleted by hand are
  dropped.
- **Unattributed sources showed "none named"** in the networks table. They now
  show their own address as the block.
- **AWS's catch-all range was named "AWS AWS"**. It is now "AWS (any AWS
  service)".
- README, the review guide and the blog now open with why security groups are
  not static configuration, the backhaul risk of large on-premises CIDR blocks,
  and the need for a management and observability mechanism to shrink them.

## 5.7.0 - 2026-11-22

- **Where traffic comes from.** A new table in the review lists one row per
  network, grouped by kind, for the window chosen: its CIDR blocks, ports,
  sources and flows in and out, interfaces reached, and first and last seen,
  with a search and filter. On-premises ranges, other AWS accounts, AWS
  services by region, Lambda outside a VPC (shown as the region's shared EC2
  ranges, since AWS publishes no Lambda ranges) and SaaS such as Salesforce,
  Zscaler, Okta and GitHub each show separately. Each window carries
  `networks`.
- **Other accounts are named automatically.** `read` records every account's
  VPCs in `~/.sg-tightener/review/vpcs.json` (built from earlier reads the
  first time), and the report names traffic from them as
  "account name (id), VPC name". `--internal` still wins on the same range.
- **Tabs.** The page is split into Traffic, PrivateLink and Exposure tabs, each
  with its critical and high count; the address keeps the tab.
- **PrivateLink inventory.** The PrivateLink tab lists every endpoint service
  and interface endpoint, not just the risky ones, with the sources, networks,
  ports and refusals through each endpoint for the window chosen
  (`pl_inventory`).
- The demo includes Salesforce callers and a sibling account.

## 5.6.0 - 2026-11-22

- **Every graph has the time window.** The **Time window** drop-down is now on
  Needs attention and Ports as well as the top and the three timelines, all in
  step. (Exposure, PrivateLink and the rules table describe the configuration
  now and do not change with the window.)
- **No data is shown as no data.** Every window is built, whatever was read.
  When one reaches back further than the flow logs read, a note beside each
  graph says from when there is data and how many of the window's days were
  read, the time not read is shaded and labelled **No data** on each timeline,
  the over-provisioned lines stop where the data does, and the `read --days`
  command that fills it is given. Partly read periods are shaded lighter. The
  drop-down marks such windows "data for N days only" or "no data". Each
  window carries `covered`, the share of each bar read.
- The console's rejected traffic says which accounts have no data for the
  window chosen, and from when they do (`first`, `covered` per account).
- The demo reads 180 days again, so its year window shows what missing data
  looks like.

## 5.5.0 - 2026-11-22

- **Time window drop-down.** The review's timeline buttons are now a **Time
  window** drop-down (last 24 hours, week, month, 3 months, 6 months, year), at
  the top and above each timeline (refused, over-provisioned, let in), all kept
  in step. Windows not read yet are greyed out with the days to read.
- **A year.** `sg_review.py read --days 365` (and `watch`) reads back a year,
  shown a bar a week ("w/c 5 Nov"), to see yearly batches and DR tests before a
  rule is removed. The page still opens on the longest window up to 6 months.
  The console's rejected traffic offers **Last year** too. The demo covers a
  year.

## 5.4.0 - 2026-11-22

- **Extract rule, one destination at a time.** Refused traffic is turned into
  one rule per destination address by default, numbered "1 of 7", each card
  with its own command, a **Copy this rule's command** button and, opened from
  the console, **Propose this one in the console**: add one, check its refusals
  stop, then the next. A card warns when the destination's security group is on
  other interfaces too, with the `sg_db.py asset-plan` command that gives the
  interface a group of its own. The same range into the same group is written
  once. A toggle switches back to one rule per security group and port.
- **What we know about each source.** Every source is marked **Familiar**,
  **Unfamiliar** or **Do not add**, with the reasons; **What we know** opens
  the evidence: your own interface behind the address (instance, Name tag,
  operating system, type, groups), ports it is already let in on, rules that
  already allow it, first seen and whether it is new, what else it was refused
  on, and the verdict. The window counts the sources ticked by each.
- `sg_review read` reads each attached instance (`ec2:DescribeInstances`, in the
  read-only policy) for its Name tag, operating system and type; destinations
  in Extract rule show them too. The demo names its instances.

## 5.3.0 - 2026-11-22

- **Known malicious addresses.** Every source and outbound destination is
  checked against four free threat lists, downloaded daily and looked up
  locally: abuse.ch Feodo Tracker (botnet command servers), Spamhaus DROP
  (criminal or hijacked netblocks, IPv4 and IPv6), Proofpoint Emerging Threats
  (compromised hosts) and blocklist.de (recent attackers). A new source type,
  **Known malicious**, wins over the AS number and cloud ranges but not over a
  provider's own service (a CDN address keeps its provider's name).
  - Refused: "Known malicious address refused", info.
  - Let in: "Known malicious let in", critical on risky ports.
  - Outbound: "Outbound to a known malicious address", critical.
  - `watch` always posts the let-in and outbound items, whatever `--alerts`.
  - Tighten turns known malicious, Tor and scanner sources away by default
    (new option **Turn away**).
  - Console Rejected traffic marks them **known malicious** or **Tor**, with a
    filter. Your names file takes `type: threat` for your own intelligence.
  - The demo: an attacker refused on SSH for weeks, let in once a contractor
    opened ops-ssh to the world; an app server calling a botnet server.
- **Alerting scripts** in `deploy/alerts`: `sg-alerts.sh` (watch, watch-once,
  reconcile, daily) reading one settings file, with systemd units and timer, a
  launchd agent and a crontab.
- **install.sh** checks every package imports, downloads the address lists
  once, and takes `--dev` for the test packages. Run outside the venv,
  `sg_review.py` says to run `./install.sh` instead of a traceback.
- Tests run against their own data directory, never `~/.sg-tightener`.

## 5.2.0 - 2026-11-22

- **Blast radius.** The Security Group Review has a new card under the
  Tighten panel: type one address (or pick a data centre, internal, SaaS,
  internet or "anyone" address) and see every rule that admits it, worst
  first: the group, ports, the range or group reference that lets it in, and
  the network interfaces behind the group. Risky ports are marked and rules
  open to every address are counted apart. Each row shows what the Tighten
  settings would do to it (unchanged, narrowed or cut off) and the summary
  shows the reach before and after. In the demo, data centre host 10.200.4.22
  goes from 9 groups on 8 interfaces to 6 on 5.
- **`sg_review.py reach ADDRESS [--account ID] [--json]`**: the same from the
  command line, from what was already read; no AWS call.
- **Managing the risk.** New guidance in the Security Group Review guide and
  the README: internet-reachable before open on paper, read 90 days before
  removing anything, tighten admin and database ports first, flow-log blind
  spots, egress, group hygiene, recording changes made outside the tool, and
  the two numbers to report.

## 5.1.0 - 2026-11-22

- **Tighten on the timeline.** The Security Group Review's over-provisioned
  graph has a **Tighten** panel: each rule fitted to the sources that used it,
  with the room chosen per kind (internal, data centre, AWS, SaaS and partners,
  other networks), overridden per source type or per name: each address only,
  the /28, /24, /20 or /16 around each, its published or named range (Lambda,
  Zscaler, a partner from the names file), or keep the rule. Optional: drop
  sources not seen in 60, 30 or 7 days; fit rules open to every address.
- **Rules nothing used are removed by default**: a rule no source used in the
  whole read (30 days or more) is the clearest over-provisioning. The panel
  warns how many are removed and that a DR path or yearly job looks the same;
  untick to keep them.
- The graph shows the **After** point (dashed) and the refused sources each day
  on a right-hand scale, with how many the change would turn away. Rule changes
  are marked ▼ when they took away more addresses than they added (a
  tightening, such as `13.0.0.0/8` → `13.108.0.0/14`) and ▲ otherwise, so a
  spike in refusals after a ▼ shows a source was cut off. The After point is on
  the total line (a rule is fitted as a whole, while the lines by kind split its
  range by owner).
- **Propose from the page.** Opened from the console (**Review and tighten** on
  the Overview, `/review?account=ID`, served with the console's nonce CSP), it
  proposes one change request per region; opened as a file, it downloads a plan
  (`sg-tightener.plan/v1`) for `sg_db.py propose --plan`. Two-person approval
  and enforce mode apply as for any change.
- The console's state marks which accounts `sg_review` has read (`reviewed`).
- Demo: a `webhooks-in` group opened to every AWS, GitHub and Zscaler address,
  a tightening that cut off Lambda callers (refusals spike) and the range put
  back the next day. Tighten takes it from 102.4M never-seen addresses allowed
  to 208k.
- README: the Security Group Review graphs come first ("See it first").

## 5.0.0 - 2026-11-21

Breaking: every account starts in **surveillance** mode. Reports, plans and
change requests work as before, but `sg_db.py apply`, `exec`, `create-group`,
`sg_tightener apply`, `sg_compact apply`, `sg_extend` and the console's Apply
refuse until `sg_db.py check` passes and `sg_db.py mode enforce --account ID
--reason "…"` (or `mode enforce --all`) is set. `revert` works in either mode.

- **Surveillance and enforce modes**, per account with a default (`sg_db.py
  mode`), each change audited. Enforce needs a passing permission check.
- **Permission check with DryRun** (`sg_db.py check --regions R [--ou-id …]
  [--assets]`): every authorize and revoke, ingress and egress, on every
  group, and for assets creating a group, swapping an interface's groups and
  tagging, as EC2 DryRun calls, so SSO permission sets, boundaries, SCPs and
  conditions all count and nothing changes. Stored and shown on the console's
  Overview with a Check button. `apply` runs it first and changes nothing if
  any call would be refused.
- **Assets.** `import` and `reconcile` record every network interface (its
  instance, auto scaling group or EKS cluster, addresses and groups); a change
  of groups is an audit entry of its own, external when made outside the tool.
  `sg_db.py assets`, `asset-log`, and the console's Assets table with History.
- **A group of its own for one asset** (`sg_assets.py`): `asset-plan` merges
  the asset's groups and keeps only the sources that reached that interface;
  `asset-propose` makes it a change request; once a second person approves,
  `asset-apply` creates `sgt-<eni>-<time>` and moves the interface onto it;
  `asset-revert` moves it back. Auto scaling, EKS, ECS and AWS-managed
  interfaces are refused: tighten the shared group, which new instances
  inherit. IAM: `ec2:ModifyNetworkInterfaceAttribute`, `ec2:CreateTags` (write)
  and `ec2:DescribeInstances` (read).
- **IPv6 sources named**: IPv6 ranges for AWS, Cloudflare, Google, Datadog,
  ip2asn and Tor; your VPCs' IPv6 blocks, ULA and link-local count as
  internal. IPv6 works in verdicts, network ACL checks, Extract rule and
  `watch`.
- **IPv6 tightening**: `sg_tightener plan` narrows IPv6 rules wider than `/64`
  that are ULA or inside the region's VPC IPv6 blocks to the `/64`s seen;
  `::/0` and public IPv6 ranges are never touched.
- **New addresses**: each source's first sighting across everything read; a
  source is **new** when first seen in the last 7 days with at least 14 days
  of flow logs before it. Shown on the review page (New only and IPv6 only
  filters), the org page, `watch` alerts ("N new"), and the console's Rejected
  traffic tab, which also marks internal / external / IPv6 / scanning and
  filters on them.

## 4.0.0 - 2026-11-21

Breaking: two-person approval is on by default. `sg_db.py add`, `remove`,
`exec` and `adopt` record a change request instead of changing the database
at once, and `sg_tightener apply` and `sg_compact apply` refuse until the plan
is proposed and approved. `sg_db.py approvals off --reason "…"` restores the
3.0.0 behaviour for a single operator.

- **Security group console (`sg_console.py serve`).** A local web page over the
  database: every account's groups and rules (marked to add / to remove),
  change requests to propose, approve, reject and withdraw, apply and
  reconcile buttons, the audit trail with search and filters and the state
  of its hash chain, and every rejected flow across the accounts
  `sg_review` has read, with **Propose allowing** to turn a refused flow into
  a request. It listens on 127.0.0.1 only; a one-time token sets an HttpOnly,
  SameSite=Strict cookie, every change also needs the token in a header and
  JSON, the Host header is checked, and the page runs under a nonce CSP.
  `docs/console.md`.
- **Two-person approval.** A change is a request (who, why, ticket, the
  changes). A different AWS principal must approve it; a rejection needs a
  note; only the proposer can withdraw it. Approved changes become desired
  and are applied with `sg_db.py apply` (or the console); the request is
  marked applied once AWS holds them. Every step is in the audit trail.
  `sg_extend` (break-glass) and `revert` go straight through. New commands:
  `propose --plan`, `requests`, `approve`, `reject`, `cancel`, `approvals`.
- **Across an OU.** `sg_db.py import` and `reconcile` take `--ou-id`, `--org`
  and `--accounts` and assume `--role-name` in each account; other commands
  take `--account`. `sg_review.py watch --ou-id|--org` alerts on rejected
  traffic in every account. The org page (`sg_review.py org`) has an
  **All rejected traffic** table across every account.

## 3.0.0 - 2026-11-21

Breaking: security groups are managed through a local database, Terraform
cannot manage them with this solution, and the 2.8.0 drift Lambda is removed.

- **Security group database (`sg_db.py`).** Every group and rule lives in
  SQLite (`~/.sg-tightener/sg.db` or `$SG_TIGHTENER_DB`), held as *desired*
  and *synced*. Every change is written with who, why and an optional ticket
  to an append-only (triggers refuse UPDATE and DELETE), hash-chained audit
  trail; `verify` proves nobody edited or removed an entry. Commands:
  `import`, `reconcile`, `show`, `diff`, `add`, `remove`, `exec`, `apply`,
  `adopt`, `create-group`, `log`, `verify`.
- **Changes made outside the tool** (console, CLI, Terraform) are found by
  `reconcile`, recorded as external with who made them from CloudTrail,
  posted to Slack, and printed with how to put AWS back (`apply`) or keep the
  change (`adopt`). A person decides.
- **Every write goes through the database.** `sg_tightener apply`/`revert`,
  `sg_compact apply`/`revert` and `sg_extend` record each change.
  `apply` refuses while AWS has unreviewed external changes or the database
  has changes not applied; `revert` and `sg_extend` (break-glass) warn and go
  ahead. The fixes `sg_review` prints (page, alerts, Extract rule, restore)
  run through `sg_db.py exec --reason …`; the default-group fix is
  `sg_db.py remove --all`.
- **No Terraform for security groups.** The README says so plainly and
  `docs/terraform.md` is now a one-way migration: import, `removed` blocks or
  `terraform state rm`, `data "aws_security_group"` for attachments, an IAM or
  SCP deny on the security group write calls, hourly `reconcile`. New
  `docs/database.md`.
- **Real-time alerts are for rejected traffic.** `sg_review watch` posts only
  refused-traffic items by default (`--alerts all` for the rest), `--every`
  defaults to 5 minutes, and each run also reads a tail from the last full
  hour to five minutes ago, so a refused flow is alerted within about 10
  minutes (`--no-tail` to skip; about twice the cost of a daily read).
- **Removed:** `sg_drift_lambda.py` and `deploy/drift-alerts/` (CloudFormation
  and Terraform). Rules opened wide are still **Needs attention** items in the
  report and in `watch --alerts all`.
- IAM: `ec2:DescribeSecurityGroupRules` in the read policies;
  `ec2:CreateSecurityGroup` (one VPC) in `iam-policy-write.json`; egress and
  `CreateSecurityGroup` in `iam-policy.json`'s write statement.

## 2.8.0 - 2026-11-21

- **Real-time drift alerts.** `sg_drift_lambda.py` and `deploy/drift-alerts/`
  (CloudFormation template and Terraform module). EventBridge sends each
  successful `AuthorizeSecurityGroupIngress` and `ModifySecurityGroupRules`
  call to a Lambda function, which rates the rule it added as `sg_review`'s
  **Rules opened wide** does and, at or above `MinSeverity` (default high),
  alerts within seconds: SNS (email, chat, pager), Slack (webhook in Secrets
  Manager) and Security Hub (the same finding id as `sg_review securityhub`).
  It names who made the change and from which address, and gives the revoke
  command.
- **Optional automatic revoke** (`AutoRevoke` = `critical` or `high`, off by
  default). Groups tagged `sg-tightener-allow-wide=true` are never revoked,
  by the code and by a Deny in the function's policy.
- A CloudWatch alarm on the function's errors posts to the alert topic.
- `python sg_drift_lambda.py event.json` prints the alert a saved event would
  raise, with no AWS call.
- Drift items carry the rule they found (`rule`: protocol, ports, range, rule
  id).

## 2.7.0 - 2026-11-21

- **SSO everywhere.** Every tool that calls AWS takes `--profile` (an
  `aws configure sso` profile works). An expired or missing SSO session, or an
  unknown profile, prints one line with the fix (`aws sso login --profile X`)
  and exits 1, instead of a traceback. The CLI reference has an SSO section:
  permission sets, and how the organisation commands assume roles from an SSO
  login.
- **Internet exposure, not just open rules.** `sg_review` reads route tables
  and works out, per rule open to `0.0.0.0/0` or `::/0`, whether any interface
  using it has a public address in a subnet routed to an internet gateway, with
  network ACLs that let the traffic in. Reachable is critical on a risky port,
  high on others, low on 80/443 (load balancers on web ports left out); open
  but unreachable is low. New page section **6 Exposure and hygiene**.
- **IPv6.** IPv6 ranges, interface addresses and network ACL entries are read;
  a global range of `/32` or wider is a finding, and `::/0` is treated like
  `0.0.0.0/0`.
- **Outbound (`read --egress`).** Optional, about +50% per read. Flags
  interfaces that connected out to Tor exits, VPNs or scanners (high), and
  fits outbound rules to the destinations and ports used, with the
  `authorize-security-group-egress` and revoke commands. Without it, open
  outbound on database groups is listed (low).
- **Group hygiene.** Default security group in use (CIS 5.4), rules that trust
  another account's group, references to deleted groups, one group shared
  across tiers, and open groups no interface uses.
- **Drift alerts.** A rule added in the last 24 hours that lets in `0.0.0.0/0`,
  `::/0`, a public `/16` (IPv6 `/32`) or wider, or a private `/8` on a risky
  port becomes a **Needs attention** item straight away, naming who added it,
  from which address and when, with the revoke command. `watch` posts it.
- **AWS Security Hub.** `sg_review securityhub` (or `--out` for ASFF JSON),
  `--securityhub` on `watch`, `org` and `sg_ou_report`. Stable ids update
  findings in place; findings no longer found are archived.
- **`sg_ou_report`** adds a reachability `note` to every `0.0.0.0/0` and `::/0`
  finding, rates wide IPv6 ranges, and reports `SG (default, in use)` and
  `SG (cross-account reference)`.
- **Least privilege.** `iam-policy-read.json` (with Security Hub as a separate
  optional statement) and `iam-policy-write.json` (ingress and egress writes
  limited to one VPC, denied on groups tagged `sg-tightener=protected`).
  `iam-policy.json` gains `ec2:DescribeRouteTables`,
  `ec2:DescribeStaleSecurityGroups` and `securityhub:BatchImportFindings`.
- **Signed plans and manifests.** Plans and manifests carry an `integrity`
  block (SHA-256, the signer's ARN, the time, and an HMAC-SHA256 when
  `SG_TIGHTENER_SIGNING_KEY` is set). `apply` and `revert` refuse an edited
  file unless `--allow-modified`; older unsigned files work with a warning.
  `sg_extend` manifests are signed too.

## 2.6.0 - 2026-11-21

- **PrivateLink that is too open, on both sides.** `sg_review.py` reads the
  endpoint services the account provides (who may connect, whether connections
  are accepted automatically, the accounts connected, the load balancers behind
  them) and the interface endpoints in its VPCs, and adds a **PrivateLink**
  section:
  - an endpoint service any AWS account may connect to (principal `*`) is
    critical when connections are also accepted without review, high
    otherwise; the fix removes `*`, allows the accounts connected today and
    requires acceptance;
  - named principals accepted automatically are low;
  - a load balancer behind a service that has no security group, or does not
    apply its groups to PrivateLink traffic, is medium;
  - an interface endpoint whose security group lets in `0.0.0.0/0` is high, a
    `/16` or wider medium, with the callers flow logs saw and the ranges that
    cover them.
  Critical, high and medium findings join **Needs attention**, `watch` and
  `org`; each carries the AWS CLI command that fixes it ("Show the fix").
- **`sg_ou_report.py`** makes the provider checks across an organisation
  (`PrivateLink service`, `PrivateLink NLB` findings) and labels security group
  findings on interface endpoints' groups `SG (PrivateLink endpoint)` rather
  than counting them twice. A role without the newer PrivateLink permissions
  is reported, but does not make the account incomplete.
- `iam-policy.json` gains `ec2:DescribeVpcEndpointServicePermissions` and
  `ec2:DescribeVpcEndpointConnections`.
- The demo has an endpoint service open to every account behind a load
  balancer that does not filter PrivateLink traffic, and a Secrets Manager
  endpoint open to `10.0.0.0/8`.

## 2.5.0 - 2026-11-21

- **`sg_review.py` verdicts and Needs attention.** Every refused source gets a
  verdict with a severity (critical, high, medium, low, info) and a one-line
  reason, worked out from what `read` already collected: flows, CloudTrail rule
  history, network ACLs, attribution and the names file. No new AWS call or
  permission. The verdicts are internal scan (critical), scan (info: the
  defences working), fixed since, broken by a change, stopped working, network
  ACL, new address of a client, same provider, health check refused, own
  traffic blocked, partner refused, service refused, retrying and refused.
  Sources let in are checked too: a scanner or Tor exit let in is critical on a
  risky port and high on other non-web ports; a hosting provider let in on a
  risky port is high.
  - A **Needs attention** box at the top of the page lists only the critical,
    high and medium items, grouped by the change, source or provider and ranked
    by severity, then flows times days. Each has its evidence, one action,
    **List these sources** and **Extract rule**.
  - When a CloudTrail rule change caused the refusals, the item names who made
    it and offers **Restore the revoked rule**: the exact
    `authorize-security-group-ingress` command that puts the entry back. A red
    triangle on the refused graph marks the change; selecting it lists the
    sources it cut off.
  - Each refused row, and each flagged let-in row, shows its verdict chip and
    reason.
  - **Extract rule** starts from the verdicts: wanted traffic starts ticked,
    and the dialog offers the restore when a change caused the refusal.
- **New: `sg_review.py watch`** (alert mode). Reads only the flow logs not
  read yet in the last day, builds the last 24 hours and posts the new Needs
  attention items at or above `--min-severity` to a Slack webhook and/or by
  SMTP email. An item still open is posted again after `--repeat` hours; one
  that closes and comes back is posted at once. `--max-cost` skips an expensive
  read; `--loop` runs it every `--every` minutes.
- **New: `sg_review.py org`.** Lists the accounts in an OU (and the OUs under
  it), assumes a role in each, confirms one combined cost, reads them, and
  writes each account's page plus `index.html` and `org.json`
  (`sg-tightener.review-org/v1`): the Needs attention counts and items per
  account, worst first. Accounts whose role cannot be assumed are listed and
  the exit code is 2.
- The demo gains the cases: a revoked rule that cut off two callers, an
  internal host scanning twelve ports, and Censys and a Tor exit let in on RDP
  through a `0.0.0.0/0` rule.

## 2.4.0 - 2026-11-21

- **New: `sg_review.py`**, moved here from the AWS Cloud Risk Review console,
  where it was the Cloud Assurance tab "Security Group Review". `read` reads
  one account's security groups, interfaces, network ACLs, VPN routes, flow
  logs and 90 days of CloudTrail rule changes, then its flow logs by Logs
  Insights a slice at a time (hourly, six-hourly, daily, up to 180 days),
  kept in `~/.sg-tightener/review` so a later read fills only the gap; the
  cost is estimated from earlier reads and confirmed first. `report` writes one
  self-contained HTML page with no server and no network: refused sources,
  over-provisioned addresses and active sources over time, each source named
  (internal, data centre, AWS service, SaaS, AS number, from lists downloaded to
  `~/.sg-tightener/ipintel`), every rule's status (Tighten, Unused, Open to all,
  Too early, Incomplete, Not logged, In use) with ranges from `plan`'s own
  fitting, and CSV and approved.json downloads. `approved` writes the
  approved.json from the command line; `demo` writes a made-up account's page.
  The console's own sign-in is not needed: credentials come from the usual
  chain (`--profile`, `aws sso login`). `iam-policy.json` gains
  `ec2:DescribeVpnConnections`, `ec2:GetManagedPrefixListEntries`,
  `cloudtrail:LookupEvents` and `iam:ListAccountAliases`.
- **`sg_review.py` attribution, ports and Extract rule.**
  - Every source carries everything the lists know about it: the matched
    range, AWS service and region, the AS number, owner, country and announced
    block.
  - The refused and active graphs can be coloured by kind, by **network** (the
    ten busiest AS numbers, AWS services, SaaS providers or named ranges), or by
    **port class**. Selecting one colour in a bar lists just those sources.
  - A new **Ports** section shows the busiest refused and let-in ports, each
    with its service and class (web, remote admin, database, Windows and
    directory, containers, file transfer, mail, messaging, network and
    monitoring, other by range). Risky classes are marked.
  - **Extract rule**, on the refused graph and on each refused source, turns
    the sources listed into inbound rules, one per security group, protocol
    and port. For each rule it shows the port's class and what reaching it
    means, the group and its rules today, the interfaces it applies to, and
    each source's full attribution with a tick box. Scanners and internet
    sources on risky ports start unticked, and sources a rule would not let in
    (network ACL, deleted interface) are listed with the reason.
  - Extract rule writes the `aws ec2 authorize-security-group-ingress`
    commands and a JSON file (`sg-tightener.extracted-rules/v1`). Nothing is
    applied.
  - The rules table and CSV gain the port class and service.
- **`sg_review.py` source types.** Every SaaS or internet source is given a
  type from a built-in list of AS numbers and owner-name patterns
  (`sg_ipintel.ORG_ASNS`, `ORG_NAMES`): CDN, secure access service, SaaS,
  anyone's hosting, internet scanner, Tor or VPN exit, or other. Sources are
  named by provider ("Censys", "DigitalOcean") with the AS number kept beside.
  - Both graphs gain **Colour by: Source type**; sources carry a type chip.
  - Extract rule starts known scanners and Tor or VPN exits unticked, and warns
    about CDN and secure access addresses (shared by every customer) and
    anyone's hosting. The JSON gains `source_type` and `provider`.
  - Google Cloud and Oracle Cloud customer ranges, and hosting networks, are
    now "other networks", not SaaS, so they no longer count as SaaS in the
    over-provisioned split.
- **`sg_review.py` Tor exit list.** The Tor Project's list of exit relays
  (check.torproject.org/torbulkexitlist) is downloaded daily with the other
  address lists. A listed address is a Tor exit whatever network hosts it, so
  exits on ordinary hosting networks are no longer missed.
- **`sg_review.py` names file.** `~/.sg-tightener/names.yaml` (or
  `report --names FILE`, YAML or JSON) names partners and other known networks
  by range or AS number, with a type (partner, internal, datacentre, saas,
  security, cdn, hosting, scanner, anon, other) and a note. Named sources win
  over every public list and show as **Partner** (or their type) on the page;
  partners count as "External: SaaS and partners". `sg_review.py names` writes
  an example file or checks yours. `requirements.txt` gains `pyyaml`.

## 2.3.0 - 2026-11-20

- **Change (`plan`, `sg_extend`): exact rule fitting.** When observed
  addresses do not fit the rule budget, the CIDRs are now chosen exactly: the
  at most `--max-rules` blocks that grant the fewest never-observed addresses.
  This replaces raising the tolerance in steps and force-merging neighbours,
  which on clustered traffic granted 25 to 60% more unused addresses and often
  left rule slots empty. Plans are never wider than 2.2.0's (tested against
  2.2.0's code, kept in `tests/fixtures/legacy_collapse.py`). The tolerance
  blocks are still the finest result, so headroom for new hosts is kept.
- **Change (`plan`): budget split by savings.** A group's slots go to the
  rules where they save the most addresses, not in proportion to how many
  blocks each rule needs, so a rule of 30 neighbouring hosts no longer takes
  slots a rule spanning a /16 needed.
- **Performance:** counting addresses is a binary search, not a scan; 2,000
  addresses take 0.02 s instead of 14 to 28 s, and `plan` no longer collapses
  each rule twice.
- The warnings `widening tolerance to …` and `force-fitting …` are replaced by
  one: `N blocks at tolerance T exceed the B rule budget; merged into M …`.

## 2.2.0 - 2026-11-20

- **Fix (`sg_diagnose`):** a rejected source counted as covered if any rule
  in any group allowed it, on any port, so the breakage tightening causes
  stayed hidden. Each rejected flow is now judged against the groups on its
  own destination interface, on its protocol and port. `--manifest` marks
  flows a revoked rule would have admitted. It prints the `sg_extend` command
  that restores access, and records flows (not just addresses) in
  `approved.json`, saying plainly that recording alone changes nothing.
- **Fix (`plan`):** flows now record the `interface-id` that logged them, so
  where VPCs reuse addresses a source is granted only in the VPC it reached.
  Records logged by the sending side are ignored. Without an interface id, an
  address used in several VPCs is kept per rule and listed under
  `ambiguous_destinations`.
- **Fix (`sg_viz`):** destinations resolve by interface id and delegated
  prefix (EKS pods), overlapping VPCs become separate connections, and
  security-group reference rules match: connections carry the source's own
  interface and groups (`src_eni`, `src_groups`). One unknown group id no
  longer aborts the export.
- **Fix (org reports):** an account whose role could not be assumed, or a
  region whose scan failed, looked the same as a clean one and the run exited
  0. Every account now has a `scan_status`, the JSON carries `complete` and
  `errors`, and the exit code is 2 when the scan was incomplete (1 still wins
  for CRITICAL). `::/0` is treated like `0.0.0.0/0` in both reports, and
  boto3 clients are created under a lock (Sessions are not thread-safe).

## 2.1.0 - 2026-11-20

- **PrivateLink.** `plan` never touches a group on a Network Load Balancer
  behind a PrivateLink endpoint service. Flow logs do not record
  endpoint-to-NLB traffic, and with inbound-rule enforcement on (the default)
  the NLB's rules see the consumers' own addresses, so the plan saw no
  evidence and would have revoked every consumer's access. NLBs with
  enforcement off are planned as before. Interface endpoints (consumer side)
  were already handled and are now tested. `plan` needs
  `ec2:DescribeVpcEndpointServiceConfigurations` and
  `elasticloadbalancing:DescribeLoadBalancers` (added to `iam-policy.json`);
  without them, groups on load balancer interfaces are held back.
- **Fix (safety):** `plan` tightened every group in the region, including
  groups in VPCs the analysed flow logs never covered; those had no evidence
  and lost every eligible rule. `analyse` now records the flow logs' resources
  in `approved.json` (`flow_log_check.resources`) and `plan` lists uncovered
  groups under the new `skipped_groups` instead.
- **Fix:** rules for all traffic (`-1`) could not be applied or reverted: the
  plan sent `FromPort`/`ToPort` of `null`, which boto3 refuses. Plans and
  manifests from 2.0.0 are cleaned when applied or reverted.
- **Fix:** a replacement already covered by a rule the plan keeps (same
  protocol and ports) was authorised again, which fails as a duplicate after
  the broad rule has been revoked, halting apply mid-group. It is now dropped.
- **Fix (`sg_extend`, safety):** with `--include-public`, AWS-service ranges
  (for example a whole regional EC2 prefix) were added to every discovered
  group, not only the groups whose interfaces received those flows.
- **Fix (`sg_extend`):** destinations were matched to interfaces by address
  across the region, so where VPCs reuse a range the twin VPC's group was
  opened too, and EKS pod addresses (delegated prefixes) never resolved. The
  flow record's `interface-id` now decides; without it, an address used in
  more than one VPC is skipped with a warning.
- **Fix (`sg_extend`):** one duplicate made AWS add nothing while the run
  reported partial success; the remaining rules are now added one by one. An
  unknown `--groups` id crashed the run after confirmation; it is now
  reported first and recorded as `NOT_FOUND`. A connection error no longer
  loses the manifest, which is written after every group; the exit code is 1
  when any group failed.
- **Fix:** `sg_compact` revert restored merged rules without their
  descriptions; compact plans now carry `restore`.

## 2.0.0 - 2026-11-17

First release from its own repository (the `v1.x` tags belong to cloudtorepo,
whose history this repository carries). Major because `approved.json` gains
per-destination evidence and `plan` now gives each group only the sources that
reached it. `sg_tightener.py --version` prints the version.

- **Own repository.** Moved out of
  [cloudtorepo](https://github.com/andrewbakercloudscale/cloudtorepo) (where it
  lived in `sg-tightener/`) with its history.
- **Fix:** `sg_diagnose` crashed with a `TypeError` on every run since the
  flow-log preflight was added. It now uses the same preflight as `analyse`.
- **Fix (safety):** `plan` now rebuilds each eligible rule only from observed
  private addresses inside that rule's own CIDR, and clips any widened block
  back to it. Before, every eligible rule in the region received the same
  replacement set, so a plan could allow sources a rule never allowed,
  including public `/32`s from `approved.json`. Rules with no observed traffic
  are listed under the new `removed_without_evidence` plan field. The budget is
  shared across a group's rules.
- `iam-policy.json` gains `transfer:ListServers`, `transfer:DescribeServer`
  and `ec2:DescribeVpcEndpoints`, which `sg_transfer_audit` needs.
- New documentation under `docs/`, CI on Python 3.9 to 3.12.
- **Fix (safety):** a Logs Insights answer stops at 10,000 rows without saying
  so; `analyse` and `sg_extend` took it as the whole answer and the plan then
  revoked access for every source cut off. A full answer is now discarded and
  the window split in half until each part fits; a one-minute window that is
  still full is refused.
- **Fix:** a failed or cancelled Insights query is an error, not an empty
  result, and `analyse` no longer polls with no pause.
- **Fix:** `plan` records its region and `apply` runs there. Before, `apply`
  used `AWS_REGION`, so a plan applied with the wrong one failed confusingly.
  A `--region` that disagrees with the plan is refused.
- **Fix:** the `apply` manifest recorded a whole group as done even when the
  authorise after a successful revoke failed, and was written only at the end.
  It now records each call as it succeeds. `revert` restores rule
  descriptions, exits non-zero when a call fails, and catches connection
  errors as well as API errors.
- **Fix:** `sg_diagnose --hours 2` read 24 hours; the window is now exact.
- **Fix:** `sg_extend` read every flow log as the default format. With a custom
  format its rules were built from the wrong columns, and behind a transit
  gateway from the next-hop address. It now runs the flow-log preflight and
  parses with the configured format, preferring `pkt-srcaddr`.
- **New:** `sg_viz.py export` / `overlay`: one JSON file of who talked to what,
  accepted or rejected, over time, the rule that allowed each connection, and
  which connections a plan would block.
- **Tests:** pytest, split into `tests/unit` and `tests/integration` (moto),
  with a synthetic flow-log generator. 170 tests.
- **Fix (safety):** `plan` gave each group's rule every observed source inside
  it, not only the sources that reached that group: a database on 5432 was
  granted office clients that only ever called the API on 443. `analyse` now
  writes `approved.json` v2 with `flows` (source, destination address,
  destination port, protocol), and `plan` maps each destination to its groups
  through `DescribeNetworkInterfaces` (delegated prefixes included) and keeps a
  source on a rule only when it reached that group on a protocol and port the
  rule admits. A destination no current interface owns, or an address in `ips`
  with no flow, is kept per rule and listed in the plan
  (`unattributed_destinations`, `sources_without_flows`). A v1 file still plans
  per rule, with a warning. Plans record `attribution`. `plan` now needs
  `ec2:DescribeNetworkInterfaces` (already in `iam-policy.json`).

## History before the move

- `analyse` verifies the flow-log configuration and parses per its format.
- `sg_transfer_audit.py`: Transfer Family internet-exposure audit.
- `sg_extend`: group auto-discovery and AWS service range summarisation.
- `sg_compact.py`: CIDR widening to reclaim rule budget.
- `sg_extend` became flow-log driven.
- First release: `sg_tightener`, `sg_diagnose`, `sg_ou_report`.
