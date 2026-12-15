# Running sg-tightener across an organisation: a reference design

The CLI and the console in this repository suit a team whose operators hold AWS credentials on a workstation. Some organisations want security groups tightened without giving any person write access to do it. This page describes a platform for that case. It keeps the sg-tightener planner and replaces the parts that assume an operator with credentials.

The design comes from a bank's work on a platform around sg-tightener. That code stays private, for the reasons under [Why the platform code is not in this repository](#why-the-platform-code-is-not-in-this-repository), and the pattern needs nothing from it. This repository ships none of the platform, so read each control below as a requirement you build and test yourself.

The timers, caps and limits on this page are example values. Choose your own.

## When the CLI is enough

Stay with the CLI and the [console](console.md) if all of these hold:

- the people who tighten groups may hold AWS write access themselves;
- one team can work through your accounts;
- your people sign in through IAM Identity Center, or your AWS session names otherwise identify them well enough for [two-person approval](console.md#two-person-approval);
- one team can read flow logs in every account.

Consider a platform when one of them fails.

The platform needs no person to hold write access. It does not take away the access people already have: that is a separate job for your permission sets and service control policies.

## The pattern

[![Architecture: sg-tightener on the left with the planner and rule matching kept and the rest replaced; a dist repo pins the engine; the platform plans and approves with no write access, approved changes cross a queue, and one writer applies them through a remediation role in target accounts](images/org-scale-overview.png)](images/org-scale-overview.png)

| Component | What it does | AWS write access |
|---|---|---|
| Portal UI | Serves the front end as static files. Holds no session logic and no secret | None |
| Portal API | Sign-in, sessions, scope, change requests, approvals, audit events | None to any security group |
| Inventory sync | Loads accounts and security groups from your inventory API on a schedule | None |
| Planner worker | Reads interfaces and flow data, runs the sg-tightener planner, stores one result per group. Sends approved changes to the queue and reads the outcomes | None to any security group. The only sender on the queue |
| Queue | Carries one message per approved change | None |
| Writer | Checks each message again, changes the rules, records each step | The only component with a write role |
| Dist repo | Holds the engine files at one upstream commit and builds the package the worker installs | None |

The portal database is the hand-off between the sync job, the worker and the API. The jobs and the API write rows the others read, and none of them calls another, so the portal keeps answering when an upstream API is down, and shows how old its data is.

## What it looks like built

This recording shows a portal built to this pattern, running on made-up data: the accounts, groups, addresses and people are invented. One person proposes a tightening in a non-production account, a second person approves it, the writer applies it, and the first person rolls it back.

https://github.com/user-attachments/assets/e69c8422-f62c-4e4d-b8d0-615fa11351ac

## What you keep from sg-tightener, and what you replace

| Part of sg-tightener | In the platform | Why |
|---|---|---|
| The planner (`build_plan` in `sg_tightener.py`) | Kept, unmodified | It holds the tightening algorithm, and it takes plain lists of groups, sources, flows and interfaces. It needs no AWS session |
| Rule matching (`rules_from_permissions`, `to_permission` and their helpers in `sg_db.py`) | Kept, as a copy in the writer | The writer reads AWS permissions into rules, and tests whether one rule covers another, as the engine does |
| Flow-log reads (`analyse`, Logs Insights, Athena) | Replaced by your flow-log API | The worker holds no log-read role in any account, and the team that owns flow logs can vouch for what is complete |
| `apply` and `revert` from the CLI | Replaced by the writer | A person runs the CLI with their own credentials. The writer is a service with one role and its own checks |
| The console | Replaced by the portal | The console listens on localhost and acts with the AWS identity of the person running it. The portal signs people in through your SSO and holds no AWS write access |
| The local store (requests, desired and synced rules) | Replaced by the platform's own request state | Approval rules differ per organisation: who may approve, how many approvals a change needs, how long one lasts |

One small package holds the planner call, and it is the only deployed code that imports the engine. The writer's parity test and the dist repo's build import it too, in CI only.

### Refuse to plan on partial data

`build_plan` itself accepts `flows=None` and `interfaces=None`. The CLI's `plan` command adds a refusal around it when flow-log coverage is unknown. A platform that calls `build_plan` directly gets none of that, so wrap the call and have the worker refuse for the whole account and region when:

- interface data or PrivateLink endpoint-service data is missing;
- any input is older than a limit (48 hours);
- the flow source gave no record that its data is complete for the whole window;
- flow evidence for different VPCs covers different windows.

Have the wrapper check the plan that comes back as well. It refuses a plan that touches a group it told the planner to skip, or that adds an IPv4 rule narrower than your floor (/24, because single-address rules break when addresses change). Store the reason with each refusal and show it in the portal. Treat "no recommendation, for this reason" as a result the owner can act on.

A group attached to no interface gets no recommendation, because there is no traffic to learn from. Show it as a finding all the same: its rules take effect the moment something attaches it.

## Pinning the engine

sg-tightener changes often, and the platform changes production firewalls with its output. Pin one commit and make every move of the pin a reviewed pull request.

1. **A dist repo holds the engine files byte for byte.** It holds the three engine modules (`sg_tightener.py`, `sg_db.py`, `sg_store.py`) and the `LICENSE`, at one full upstream commit SHA. A lock file records the SHA and a SHA-256 per file.
2. **CI proves the copy.** On every pull request and on a schedule it checks that:
   - the files are byte-identical to upstream at that SHA;
   - the SHA is an ancestor of upstream's default branch. GitHub serves a commit that exists only in a fork through the upstream repository's URL, so a SHA that resolves proves nothing by itself;
   - a generated summary of the surface you call (function signatures, the plan's key paths) matches the committed copy, so a reviewer sees an interface change as a diff;
   - the package builds twice to identical bytes.
3. **The platform installs the package by exact version and hash.**
4. **A person starts each bump.** They run a workflow with an upstream SHA. One job runs upstream's code with a read-only token and produces a patch. A second job holds the write token and runs no upstream code. It derives the engine files from upstream again with git, compares them with the patch, and opens the pull request. The interface summary is the one file only upstream's code can produce, so CI regenerates and compares it on the branch. People review and merge.
5. **The platform carries no patches.** When the engine needs a change, send it upstream as a pull request and move the pin once it merges. Cover a gap in the meantime with a wrapper in your own package.

**Keep the engine out of the writer.** Importing `sg_db` also loads the planner and the store, and the writer holds the write role. Copy the few rule helpers the writer needs and keep the MIT notice with them. Add a parity test that runs the copies and the pinned originals on the same fixtures and compares their source. The writer keeps its own record of the pin for that test, so make moving it part of every bump, and have CI fail when the writer's pin and the dist repo's lock differ.

## Security design

Assume any one component can be wrong or compromised. The component that writes to AWS checks everything it can for itself.

### One writer holds the only write role

Give each workload its own IAM role, bound to its own Kubernetes service account (IRSA on EKS). Only the writer's role can assume the remediation role in a target account.

The remediation role is the backstop on the AWS side, for the case where someone bypasses the message path:

- deploy it only into accounts you have switched to enforce, so AWS refuses a write anywhere else;
- allow only the security group rule actions and the describe calls;
- trust only the writer's role.

The writer needs no database access, no directory access and no secrets. It has a queue to receive from, a control table to read, a table of its own to write, a topic it publishes alerts to, and the role to assume. Keep it small enough for one reviewer to read in full.

"The only write role" describes the running system. Three kinds of access reach that role without holding it:

- someone who can start a pod under the writer's service account holds the writer's role, so role separation inside one cluster is as strong as the cluster's own access control;
- someone who can merge to the writer's repository or its deployment configuration ships code under that role;
- someone who can change the writer's IAM role, or the trust policy of the remediation role, can widen or assume it.

Protect those three paths with the review and alerting you give any production write path.

### A queue between planning and applying

The portal never calls the writer, and the writer never calls back. An approved change crosses an SQS FIFO queue as one self-contained message: the change document, its hash, the proposer, the approvers and the times. The writer needs no access to the portal's database to check it.

- The queue policy lets only the worker's role send and only the writer's role receive.
- The message group is the security group (account, region, group id). Reverts use a lane of their own, so a failing change cannot hold up its own revert. FIFO order only reduces contention. The writer's lease and a conditional record in its own table keep two runs off one group.
- Each message carries a deadline (15 minutes after Apply). The writer makes no AWS write after it plus a short margin (5 minutes).
- Failed messages go to a dead-letter queue that raises an alarm on any message. No platform role may delete from it.

The queue does not authenticate what the worker sends. Whoever controls the worker can put any message on it, which is why the writer's own checks matter more than the queue.

### Identity from the SSO and directory you already have

The portal keeps no user store and defines no roles of its own.

- **Sign-in** goes through your OIDC provider with the authorisation code flow and PKCE. The API keeps an opaque session row on the server behind a host-only cookie, and the browser never holds an identity or access token. Every write checks a CSRF token and the `Origin` header.
- **Scope** comes from groups your directory already has. A security group tagged with its owning system is visible to that system's groups. An untagged one follows who has access to its account. Anything outside your scope answers 404, so "absent" and "not yours" look the same.
- **Approvers** come from directory groups too, named by immutable id on a list your security team reviews. The portal never resolves an approver group by name at run time, because whoever can create a group can choose its name.

Scope by tag has a cost. Anyone who can tag a security group can move it into their own scope. Restrict who may set the owner tag, and have the writer refuse a change when the tag differs from the one on the request.

### Two-person approval, checked live

- The portal fixes the approver list when the request is proposed and stores it with the request. It refuses a request that nobody but the proposer could approve.
- At approval, the portal checks that the approver is a different person from the proposer, is on that list, and is still a member of an approver group, read from the directory at that moment. If the directory read fails, the portal refuses the approval.
- The portal decides how many approvals a change needs, never the browser. It reads from the rules whether the change opens access. It knows from its own records whether the planner recommended the change or a person wrote it. A tightening the planner recommended needs one approver. A change someone wrote by hand needs a second, even when it only narrows, and a change that opens access needs that second approver to come from the security team. On top of that, a request that needs approval also needs the account's security contact, unless the security team has lifted that step for a non-production account.
- An approval lasts a fixed time (3 days).

### One hash binds what was approved

Each request changes one security group. At propose, the API reads the group live and computes a hash over the proposer, the approver groups, the target and its owner tag, a fingerprint of the group's current rules, the changes, the ticket reference and the reason. Approve and apply carry that hash.

Inside the portal, an approval covers one exact change: the portal cannot attach it to another group, another set of changes or another reason. If anyone changes the group's rules between propose and apply, the live rules no longer match the fingerprint in the approved document, and the writer refuses the change. Keep one file of test vectors in the portal's and the writer's repositories and fail either build when its output differs, because both must normalise rules the same way.

The hash has no key, so anyone who can build a message can compute it. It shows that a message is consistent with itself and says nothing about who issued it.

### Audit written before the action

For every state change, the API writes an audit event first (who, what, the request hash) and refuses the action if that write fails. It then acts and writes the result. An attempt with no result raises an alert. The worker does the same before it sends to the queue.

The writer keeps a second trail of its own: its intent and each step, written before it moves on. Every AWS call it makes carries the request id in the role session name, so CloudTrail in the target account ties each rule change to one request.

Limit the roles on the audit table to put and query, with no update or delete. That still leaves both trails short of tamper-evident: whoever holds a role that can put an item can overwrite one by its key, and a periodic export misses an item changed and changed back between exports. If you need that property, record CloudTrail data events for both tables or stream their changes to write-once storage, in an account the platform's roles cannot reach.

### The writer re-checks everything it can

Before any write, the writer:

- recomputes the request hash from the change document, and checks the reason text against it;
- checks the message is in time, and that the approvals are present, in order, by different people and inside the approval window;
- decides from the rules and its own live read whether the change opens access, and counts the approvals that needs. The message tells it whether the planner or a person wrote a narrowing, and it cannot check that. A forged message can pass a hand-written narrowing off as a planner tighten, which needs one approval fewer;
- reads the control table (below);
- applies the caps;
- reads the group live: its rules must still match what was approved (a revert tolerates other drift), its owner tag must be unchanged, and it must not be a group that EKS manages;
- checks every rule it would add against the guards.

The writer refuses the whole message when one check fails, and records the reason. A message it cannot verify at all (a wrong hash, an unknown schema) gets no record: the writer leaves it for the dead-letter queue, and the alarm there is the evidence.

The writer can check the shape of the approvals. It has no directory access, so it cannot prove that real people gave them. Whoever controls the portal or the worker can forge a message with approvals in it. The writer's checks limit a forged message to this:

- a forged tighten can remove rules and cut traffic off, up to the caps;
- a forged opening change can add access inside the opening guards, in accounts where the opening switch is on. The guards allow private ranges of a limited width, a limited port count, and a security group in the same account and VPC as a source, which has no width;
- a forged revert inside the revert window needs no approvals, and puts a group back as it was before a change the writer recorded.

No forged message can add a world-open rule or touch an account outside enforce, and the caps apply, except that a revert skips the per-group cap. The switches in the control table are how you stop one in progress.

### Add before remove

The writer replaces a rule in this order: add the new rules, read them back until AWS shows them, wait (10 seconds), then remove the old ones. If the add or the read-back fails, it removes nothing. If the remove fails, both sets of rules stand and the outcome says so. The usual failure part-way leaves the group wider than planned, with traffic still flowing.

The read-back proves the API shows the rule. It does not prove every interface applies it yet, and the AWS documentation puts no figure on that delay, so the wait is a judgement. The group also needs a free rule slot for each new rule before an old one goes. Have the writer check for room before its first write.

A finished run records one outcome: applied as planned, incomplete, unknown, or not applied with the reason. "Unknown" means the group moved and the writer cannot confirm what it did, so a person must look. A run that dies part-way leaves an intent with no outcome. Alarm on an intent that stays open, and send it to a person. After an applied outcome, the worker verifies the group through its own read path, separate from the writer's.

### Caps, kill switches and hard refusals

**The control table.** One DynamoDB table holds each account's mode (enforce or not), the global switches for tightening, opening and reverting, a second opening switch per account, and a deny list of groups. The writer reads it before every write.

- No platform component can write it. A resource policy on the table denies every principal except the infrastructure pipeline, which sets account modes through reviewed pull requests, and a role your security team holds, which sets the switches and the deny list. Security can stop all changes of one kind, or all changes to one group, in seconds and without a merge.
- A missing item counts as off: an account with no item is not enforced, and a missing switch is off. If the writer cannot read the table, it refuses every change.

The infrastructure pipeline is the exception to "No platform component can write it", and it needs its own controls:

- its role can change the policy on the control table, and on the writer's table, which holds the records that reverts are built from;
- anyone who can run a workflow in the pipeline's repository can use that role, unless you limit its trust to a protected branch or environment;
- an alert on every change the role makes to either table helps only while the alert itself exists, so watch for changes to the alert too.

**Caps** limit the damage of a bad plan, a bad approval or a forged message. Example values: one change per group per day (a revert skips this one, or the fast revert below could not run), 20 groups per account per hour, 100 groups per hour and 500 per day across all accounts. The writer refuses to start when its configuration sets an hourly or daily cap above the ceiling in its code, or loosens a guard.

**Hard refusals** hold whatever the approvals and switches say:

- a rule open to `0.0.0.0/0` or `::/0`, in any change, a revert included;
- groups that EKS or its load balancer controller manages;
- a group whose owner tag changed since the request;
- an account outside the writer's own allowlist;
- for any change except a revert, a group whose live rules differ from what was approved;
- for a change that opens access: a public source, all protocols, more than a set number of ports (16), a range wider than a set size, or a group in another account or VPC.

### Revert

The writer records the rules each change removed and added. A revert puts back what the change removed and takes out what it added, from that record.

- Inside a window after the change (24 hours), one requester in scope may revert alone, with no approval. The person who sees the break can undo it without waiting for an approver.
- That shortcut holds only while the change is the latest one on its group. Otherwise one person could undo part of a later change that two people approved.
- After the window, a revert is an ordinary request and needs approval.
- A revert never re-adds a world-open rule. The writer refuses the whole revert of a change that removed one, and someone who still holds write access in the account restores what is needed there.
- Reverts have their own switch in the control table.

Pick the window with connection lifetimes in mind. Removing a rule does not end the tracked connections it allowed. They last until they time out, and the default idle timeout for an established TCP connection is 5 days on most instance types, and a connection that keeps sending never times out, so a break can show up late. A longer window lets one person fix a slow break. It also lengthens the time in which someone could send a forged revert.

## One change, end to end

```mermaid
sequenceDiagram
    actor R as Requester
    actor A as Approver
    participant API as Portal API
    participant W as Planner worker
    participant Q as Queue
    participant WR as Writer
    participant AWS as Target account

    W->>W: Run the planner, store a recommendation
    R->>API: Propose, with a reason
    API->>API: Live read, whether it opens access, approver list, request hash
    A->>API: Approve
    API->>API: Different person, still a member
    R->>API: Apply
    W->>Q: Audit event, then one message
    Q->>WR: Receive
    WR->>WR: Hash, approvals, control table, caps
    WR->>AWS: Read the group live
    WR->>AWS: Add the new rules
    WR->>AWS: Read back until present, then wait
    WR->>AWS: Remove the old rules
    WR->>AWS: Final read of the group
    WR->>WR: Record the outcome in the writer's table
    W->>W: Read the outcome from the writer's table
    W->>AWS: Verify through the inventory API
```

The portal API records an audit event before each of its own steps. The writer records its intent before the first add, and each step after it.

## Why the platform code is not in this repository

- The portal, the sync job and the worker are clients of one organisation's SSO, directory, account inventory API and flow-log API, and would run nowhere else.
- Approval policy is local. Who may approve, which changes need a second person and how long an approval lasts are that organisation's decisions, written into its code and tests.
- The code and its configuration name accounts, groups and people.
- sg-tightener keeps the job every user shares, which is to turn flow evidence into tighter rules. A platform built around it changes at its own pace, and general fixes can come back here as pull requests.

## Trade-offs

### What it costs

- You run and own more. The CLI is a set of scripts and one database. The platform is a UI, an API, two jobs, a writer, a queue with its dead-letter queue, a topic for alerts, three tables, a database, the roles between them and a dist repo. Each needs a deployment, alarms and someone on call.
- You depend on internal data APIs. No recommendation appears until the inventory API and the flow-log API exist, stay up and say when their data is complete. An account with no complete flow data gets no recommendation.
- Planning is slower. The CLI plans one account in the time it takes to read its flow logs. The platform plans on a schedule from data that can be a day or two old, and a request can wait days for approval.
- The writer refuses a change when the group has drifted. Any rule change between propose and apply fails the live check, and the request starts again with new approvals.
- Ownership of the rules has to be settled first. A Terraform pipeline that still declares a group's old rules puts them back at its next apply. [Moving security groups out of Terraform](terraform.md) describes that problem for the CLI's database, and the platform has the same one.
- The /24 floor keeps unused addresses open: the /24 around each source seen, never wider than the rule it replaces. At the CLI the floor is a flag on each plan, and off by default.
- The queue holds personal data. Each message carries the identities of the people who proposed and approved it, and the rule content. Encrypt the queue and set its retention on purpose.
- The pin needs upkeep. Each move is a review, and an old pin misses upstream fixes.

### What you gain over the CLI, account by account

- Tightening no longer needs a person with write access. One role, on one small service, makes the changes. The exception is putting back a rule open to the whole internet, which the writer never does.
- The approval check reads directory membership at the moment of approval, for every identity type. The console's check is exact for IAM Identity Center and IAM users, and depends on session naming for other roles.
- A team sees its own groups, proposes its own changes and reverts its own breaks. No central team has to make each change for them.
- Security holds switches that stop a kind of change everywhere in seconds.
- Hard refusals and caps apply whoever approved the change. The one exemption is that a revert skips the per-group cap.
- Each change leaves an audit event before it, step records in the writer and a request id in CloudTrail.
- Every account gets the same window, the same floor and the same refusal on incomplete data.

The limit of flow-log evidence stays. Flow logs show the traffic inside the window you read, and a quarterly job or a DR test can fall outside it, on the platform as on the CLI. Read [Known limitations](how-it-works.md#known-limitations) before you enforce anything.
