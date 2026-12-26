# Running sg-tightener across an organisation: a reference design

The CLI and the console in this repository suit a team whose operators hold AWS credentials on a workstation. Some organisations want security groups tightened without giving any person write access to do it, in more accounts than one team can work through. These pages describe a platform for that case. It keeps the sg-tightener planner and replaces the parts that assume an operator with credentials.

The design comes from a bank's work on a platform around sg-tightener. That code stays private, for the reasons under [Why the platform code is not in this repository](#why-the-platform-code-is-not-in-this-repository), and the pattern needs nothing from it. This repository ships none of the platform, so read each control in these pages as a requirement you build and test yourself. The timers, caps and limits are example values. Choose your own.

| Page | Read it when |
|---|---|
| This page | You want to know whether you need a platform, what its parts are, and what it costs |
| [Evidence](org-scale-evidence.md) | You are building the part that reads flow logs and makes suggestions |
| [Changes](org-scale-changes.md) | You are building requests, approvals, the writer or undo |
| [Operating it](org-scale-operating.md) | You will run it: stopping it, watching it, releasing it, bringing accounts in |

## When the CLI is enough

Stay with the CLI and the [console](console.md) if all of these hold:

- the people who tighten groups may hold AWS write access themselves;
- one team can work through your accounts;
- your people sign in through IAM Identity Center, or your AWS session names otherwise identify them well enough for [two-person approval](console.md#two-person-approval);
- one team can read flow logs in every account.

Consider a platform when one of them fails. The platform needs no person to hold write access. It does not take away the access people already have: that is a separate job for your permission sets and service control policies.

## Two rules that shape everything

**The part people use cannot write to AWS, and the part that writes cannot be called by people.** The portal is open to many people, so it will have mistakes. It can store a request and an approval, and it has no role that can change a security group. One small service has that role. It has no page and no API, takes approved changes from a queue, and checks each one again.

**When the platform is not sure, it does nothing and says why.** A flow log that lost records, a day that was not read, a group nobody reached, a control table that does not answer: each of these stops a suggestion or a change, and the reason is stored and shown. "No suggestion, for this reason" is a result an owner can act on. A wrong suggestion with no warning takes a system down.

## The pattern

[![Two halves with a queue between them. Above: the portal, the inventory sync, the flow-log reader and the planner, which can read AWS and change no security group. Below: the writer, which takes approved changes from the queue, reads a control table it cannot write, and changes security groups through a narrow role in each target account](images/org-scale-overview.png)](images/org-scale-overview.png)

| Component | What it does | AWS write access |
|---|---|---|
| Portal UI | Serves the front end as static files. Holds no session logic and no secret | None |
| Portal API | Sign-in, scope, change requests, approvals, audit events. Reads a group live through a read-only role. Can also serve AI assistants, read only | None to any security group |
| Inventory sync | Loads accounts, groups and interfaces on a schedule, and keeps the last good copy when a read comes back incomplete | None |
| Flow-log reader | Reads each closed day of each VPC's flow log once, and keeps what a plan needs from it. Also sends approved changes to the queue, reads the outcomes and watches what a change blocks | None to any security group. The only sender on the queue |
| Planner | Runs the sg-tightener planner over the stored evidence and stores one suggestion, or one reason, per group | None |
| Queue | Carries one self-contained message per approved change | None |
| Writer | Checks each message again, changes the rules, records each step | The only component with a write role |
| Control table | Says which accounts and groups may be changed, and holds the stop switches. No platform component can write it | None |
| Dist repo | Holds the engine files at one upstream commit and builds the package the planner installs | None |

The portal database is the hand-off between the jobs and the API. They write rows the others read and none of them calls another, so the portal keeps answering when an upstream API is down, and shows how old its data is.

You can start with the reader and the planner as one worker. Split them when one large VPC's plan holds up the reading of every other account: the two need very different amounts of memory, and the planner then needs neither the flow-log role nor the right to send to the queue.

## One change, end to end

```mermaid
sequenceDiagram
    actor R as Requester
    actor A as Approver
    participant API as Portal API
    participant P as Reader and planner
    participant Q as Queue
    participant WR as Writer
    participant AWS as Target account

    P->>P: Read each closed day once, then plan
    R->>API: Propose, with a reason
    API->>AWS: Read the group live
    API->>API: Kind of change, who may approve, request hash
    A->>API: Approve, with a note
    API->>API: Another person, a recent sign-in, a member now
    R->>API: Apply
    P->>Q: Audit event, then one message
    Q->>WR: Receive
    WR->>WR: Hash, approvals, time, control table, caps
    WR->>AWS: Read the group live and compare
    WR->>AWS: Add the new rules
    WR->>AWS: Read back until present, then wait
    WR->>AWS: Remove the old rules
    WR->>AWS: Read the group and record the outcome
    P->>P: Copy the outcome, check it against the inventory
    P->>AWS: Look for traffic the change now refuses
    R->>API: Undo, alone, inside the first day
```

[Changes](org-scale-changes.md) has each step, and what happens when one fails.

This recording shows a portal built to an earlier version of this pattern, running on made-up data: the accounts, groups, addresses and people are invented. One person proposes a tightening in a non-production account, a second person approves it, the writer applies it, and the first person rolls it back.

https://github.com/user-attachments/assets/e69c8422-f62c-4e4d-b8d0-615fa11351ac

## What you keep from sg-tightener, and what you replace

| Part of sg-tightener | In the platform | Why |
|---|---|---|
| The planner (`build_plan` in `sg_tightener.py`) | Kept, unmodified | It holds the tightening algorithm. It takes plain lists of groups, sources, flows and interfaces, and needs no AWS session |
| Rule matching (`rules_from_permissions`, `to_permission` and their helpers in `sg_db.py`) | Kept, as a tested copy in the writer | The writer reads AWS permissions into rules, and tests whether one rule covers another, as the engine does |
| Flow-log reads (`analyse`, Logs Insights, Athena) | Replaced by the reader | `analyse` reads a whole window for one Region in one run. The platform keeps a window moving for every account at once, so it [reads each day once](org-scale-evidence.md#read-each-day-once) and adds it to what it has |
| `apply` and `revert` from the CLI | Replaced by the writer | A person runs the CLI with their own credentials. The writer is a service with one role and its own checks |
| The console | Replaced by the portal | The console listens on localhost and acts with the AWS identity of the person running it. The portal signs people in through your SSO and holds no AWS write access |
| The local store (requests, desired and synced rules) | Replaced by the platform's own request state | Approval rules differ per organisation: who may approve, how many approvals a change needs, how long one lasts |

One small package holds the planner call, and it is the only deployed code that imports the engine. The writer's parity test and the dist repo's build import it too, in CI only.

## Pinning the engine

sg-tightener changes often, and the platform changes production firewalls with its output. Pin one commit, and make every move of the pin a reviewed pull request.

1. **A dist repo holds the engine files byte for byte.** It holds the three engine modules (`sg_tightener.py`, `sg_db.py`, `sg_store.py`) and the `LICENSE`, at one full upstream commit SHA. A lock file records the SHA and a SHA-256 per file.
2. **CI proves the copy.** On every pull request and on a schedule it checks that:
   - the files are byte-identical to upstream at that SHA;
   - the SHA is an ancestor of upstream's default branch. GitHub serves a commit that exists only in a fork through the upstream repository's URL, so a SHA that resolves proves nothing by itself;
   - a generated summary of the surface you call (function signatures, the plan's key paths, the reason texts you match on) matches the committed copy, so a reviewer sees an interface change as a diff;
   - the package builds twice to identical bytes.
3. **The platform installs the package by exact version and hash.**
4. **A person starts each bump.** They run a workflow with an upstream SHA. One job runs upstream's code with a read-only token and produces a patch. A second job holds the write token and runs no upstream code. It derives the engine files from upstream again with git, compares them with the patch, and opens the pull request. The interface summary is the one file only upstream's code can produce, so CI regenerates and compares it on the branch. People review and merge.
5. **Compare plans before you move the pin.** Run the old and the new engine over the same stored evidence, and read every group whose plan differs. A changelog says what was meant to change. This shows what does.
6. **The platform carries no patches.** When the engine needs a change, send it upstream as a pull request and move the pin once it merges. Cover a gap in the meantime with a wrapper in your own package.

**Keep the engine out of the writer.** Importing `sg_db` also loads the planner and the store, and the writer holds the write role. Copy the few rule helpers the writer needs and keep the MIT notice with them. Add a parity test that runs the copies and the pinned originals on the same fixtures and compares their source. The writer keeps its own record of the pin for that test, so make moving it part of every bump, and have CI fail when the writer's pin and the dist repo's lock differ.

## Mistakes this design avoids

Each of these is easy to build and looks right in a demo.

| It looks right | What goes wrong | Where |
|---|---|---|
| Plan from whatever the flow logs returned | A result cut at its row limit, a failed hour or lost records read as "nobody used this rule" | [Evidence](org-scale-evidence.md#know-when-a-day-is-whole) |
| Take every accepted inbound record for a client | A server's answers to its own outgoing connections look like clients, and keep or shape rules nobody needs | [Evidence](org-scale-evidence.md#what-is-not-a-client) |
| Suggest removing a rule that saw no traffic | The rule was added last week, or its job runs once a quarter | [Evidence](org-scale-evidence.md#how-old-is-the-rule) |
| Remove, then add, as `sg_tightener.py apply` does with a person watching | A failure in the middle cuts traffic off, and nobody is watching | [Changes](org-scale-changes.md#add-before-remove) |
| Send a write again when AWS did not answer | The platform's own change looks like somebody else's, or is made twice | [Changes](org-scale-changes.md#say-what-happened-also-when-you-do-not-know) |
| Undo by itself when traffic is refused | Anyone who keeps knocking on a closed port can open the group | [Changes](org-scale-changes.md#watch-what-the-change-refuses) |
| Let the team's Terraform catch up later | The next `terraform apply` puts the wide rule back, with no alert | [Changes](org-scale-changes.md#terraform-that-still-declares-the-old-rules) |
| Keep the stop switch in the platform | The component you want to stop can switch itself on | [Operating it](org-scale-operating.md#stopping-it) |

## Trade-offs

### What it costs

- You run and own more. The CLI is a set of scripts and one database. The platform is a UI, an API, scheduled jobs, a writer, a queue with its dead-letter queue, a topic for notices, three tables, a database, the roles between them and a dist repo. Each needs a deployment, alarms and someone on call.
- Reading flow logs costs money every day. Logs Insights charges for the data it scans, for every account you read, also for groups nobody will change this month. Measure one day of one busy VPC before you multiply.
- You depend on your inventory. No suggestion appears until something lists accounts, groups and interfaces, stays up, and says when its data is complete.
- Planning is slower. The CLI plans one account in the time it takes to read its flow logs. The platform plans from data that can be a day or two old, a new production account waits until its window is full, and a request can wait days for approval.
- The writer refuses a change when the group has drifted. Any rule change between propose and apply fails the live check, and the request starts again with new approvals.
- Ownership of the rules has to be settled for every group. [Moving security groups out of Terraform](terraform.md) describes that problem for the CLI's database, and the platform has the same one.
- A floor on how narrow a rule may be keeps unused addresses open: the /24 around each source seen, never wider than the rule it replaces. At the CLI the floor is `--min-prefix`, and off by default.
- The queue and the audit trail hold personal data: who proposed, approved and applied. Encrypt them, and set how long you keep them on purpose.
- The pin needs upkeep. Each move is a review, and an old pin misses upstream fixes.

### What you gain over the CLI, account by account

- Tightening no longer needs a person with write access. One role, on one small service, makes the changes. The exception is putting back a rule open to the whole internet, which the writer never does.
- A team sees its own groups, proposes its own changes and undoes its own breaks. No central team has to make each change for them.
- The team that owns the system decides, with the evidence in front of it. A change nobody measured also needs a second team.
- Security holds switches that stop a kind of change everywhere, without a release.
- Hard refusals and caps apply whoever approved the change. The one exception is that no cap holds back an undo in its first day.
- Each change leaves an audit event before it, step records in the writer and a request id in CloudTrail.
- Every account gets the same window rules, the same floor and the same refusal on incomplete data.

The limit of flow-log evidence stays. Flow logs show the traffic inside the window you read, and a quarterly job or a DR test can fall outside it, on the platform as on the CLI. Read [Known limitations](how-it-works.md#known-limitations) before you enforce anything.

## Why the platform code is not in this repository

- The portal and the jobs are clients of one organisation's SSO, directory, account inventory and flow-log set-up, and would run nowhere else.
- Approval policy is local. Who may approve, which changes need a second person and how long an approval lasts are that organisation's decisions, written into its code and tests.
- The code and its configuration name accounts, groups and people.
- sg-tightener keeps the job every user shares, which is to turn flow evidence into tighter rules. A platform built around it changes at its own pace, and general fixes can come back here as pull requests.
