# Operating it

Part of the [reference design for running sg-tightener across an organisation](org-scale-reference.md). It covers the control table, stopping the platform, what to watch, releases, bringing accounts in, and the pages for the people who run it.

## The control table

One DynamoDB table says what the platform may do. The writer reads it before every write.

| Item | Says |
|---|---|
| One per account | May the platform change it, who decided that, why and when |
| The switches | One for each kind of change: tighten, open, undo. Opening has a second one per account |
| A deny list | Groups that must never be changed |
| The always-keep lists | [Ranges and groups](org-scale-changes.md#always-keep-lists) that must not lose access |

- **No platform component can write it.** A resource policy on the table denies writes by every principal except the infrastructure pipeline and a role your security team holds.
- **A missing item means no.** An account without an item is not changed, and a missing switch is off. If the writer cannot read the table, it refuses every change.
- **Narrowing by hand uses the tighten switch.** The writer reads from the rules whether a change opens access, so a change by hand that does needs the opening switch. An undo always uses its own.
- **Every write to it sends an alert** to people who did not make it. Watch for changes to the alert as well.

The infrastructure pipeline is the exception to "no platform component can write it", and needs its own controls. Its role can change the policy on the control table and on the writer's table, which holds the records that undo is built from. Limit its trust to a protected branch or environment, or anyone who can run a workflow in that repository can use it.

**Keep two lists of accounts: the ones the platform reads, and the ones it may change.** Reading is safe, and it shows teams what is coming. An account moves to the second list when its owner agrees. Keep the account on both lists while its changes can still be undone, because the writer refuses an undo too in an account that is off the list.

## Stopping it

Two different needs, so two ways:

1. **Now.** One person stops the writer: scale it to zero. That takes effect in seconds and needs no approval. A change in progress finishes or stops at a recorded step, so do not kill it by force.
2. **Until we say otherwise.** Turn the switch off in the control table. It outlives a restart, a deployment and the person who stopped it. If you only stop the writer, its next deployment starts it again. The security team's role can turn a switch off directly, in seconds. Follow that with a reviewed change in the infrastructure code, or the pipeline's next run may turn it on again.

- **Decide before you need it** who may stop it, and check that each of them has the access. A right nobody has tried is a guess.
- **Write down whom to call** when none of them can be reached.
- **Make the lasting stop quick.** If it normally passes through several test stages, let a stop go straight to production, with a second person approving. Only for a stop.
- **Say how it starts again after a false alarm.** A stop that is hard to take back is a stop people hesitate to use. One example: the person who stopped it may start it again when one other person on the list agrees, and both write down why.
- **Practise it**, with a clock, in an environment where the platform runs. The practice run finds the missing right, the wrong cluster name and the pipeline that takes an hour.
- **Give undo its own switch**, so you can stop new changes and still allow undo.

A stop puts no rule back. The owner of an account can always change a rule in AWS.

## Tell somebody else

Send a notice to your security team after every run that may have changed a group: which account and group, what kind of change, who asked, who approved, and the outcome. People who did not take part are the ones who notice something odd.

If you count on those notices as a control, the platform must notice when they stop. **Have the writer refuse new changes in production while the last notice could not be sent or nobody is subscribed**, and send a test notice every hour until one goes out. Let an undo in its first day through.

## What is recorded

- **The audit events of the portal and of the sender**, written before each action: who, what, which group, the request hash. If the event cannot be written, the action does not happen.
- **The writer's steps**, in its own table.
- **CloudTrail in the target account.** Every call carries the request id in the role session name, so each rule change leads back to one request.

Limit the roles on the audit table to put and query, with no update or delete. That still leaves both tables short of tamper-evident: whoever holds a role that can put an item can overwrite one by its key, and a periodic export misses an item changed and changed back between exports. If you need that property, record CloudTrail data events for both tables or stream their changes to write-once storage, in an account the platform's roles cannot reach.

## What is left when a part is compromised

"The only write role" describes the running system. Three kinds of access reach that role without holding it:

- someone who can start a pod under the writer's service account holds the writer's role, so role separation inside one cluster is as strong as the cluster's own access control;
- someone who can merge to the writer's repository or its deployment configuration ships code under that role;
- someone who can change the writer's IAM role, or the trust policy of the role in the target accounts, can widen or assume it.

Protect those three paths with the review and alerting you give any production write path.

The writer can check the shape of the approvals. It has no directory access, so it cannot prove that real people gave them. Whoever controls the portal or the sender can forge a message with approvals in it. The writer's checks limit such a message to this:

- a forged tighten can remove rules and cut traffic off, up to the caps;
- a forged opening can add access inside the opening guards, in accounts where the opening switch is on;
- a forged undo inside its window needs no approvals and is not held back by a cap. It puts back what a recorded change removed.

No forged message can add a world-open rule or touch an account outside the writer's list. The switches are how you stop one in progress, and the notices are how you find out.

## Reading through an AI assistant

People will ask an assistant about their groups, and a read-only MCP endpoint on the portal API is a small addition: "which of my groups still allow everything", "what did the last change on this group remove", "write the pull request that takes these rules out of my Terraform".

- **Read only, by construction.** No tool changes anything, and the token is refused on every other route.
- **The person's own sign-in and scope**, worked out again on each call. No service account that sees everything.
- **A short life** (24 hours), and it ends when the person signs out. Store only a hash of the token.
- **Audit it as you audit the portal**, marked as coming from an assistant.
- **Names, tags and descriptions are text that other people wrote**, and can try to instruct the assistant. Say so in the server's instructions, and don't rely on it: the control is that no tool writes.

## Releases

- **Every environment runs the same code**, and differs only in its configuration.
- **The component that reads a new field goes first.** When the portal starts to send something new, release a writer that understands it before the portal. When the writer reports something new, release the page that shows it first.
- **A component should stop at start-up on a setting it doesn't know or a value outside its limits.** A typing error in a safety setting must not turn into a default. It also means a new setting may only reach an environment after the version that knows it.
- **Write down the way back** for each release: which component goes back first, and which stored data an older version cannot read. A folded port range that an older planner reads as one port is a rule that cuts people off.
- **Don't restart the writer or the sender while a change is running.** Give the writer enough time to finish at shutdown.
- **Keep a test account** where the real writer changes real groups. A mocked AWS agrees with whatever you believed when you wrote the mock.

## Bringing accounts in

1. Read the account. Look at the groups that get no suggestion and why, before you show it to anybody. The reasons tell you what your flow logs, inventory or tags are missing.
2. Tighten one non-production group with the owning team watching, and undo it. The undo is the part they need to have seen.
3. Do the rest of non-production, and leave time for the jobs that run weekly.
4. Production, a few groups at a time, at an hour when the owning team is at work. The first hour after a change is when most breaks show.
5. Take the rules out of Terraform as you go, and not at the end.

- Start with groups that allow a very wide range to a database, a cache or a broker. There are few callers, they are easy to name, and the gain is large.
- Know when non-production is switched off. If it sleeps on nights and weekends, a change on Friday evening has nobody to notice it until Monday.
- Count what teams see: groups that still have a suggestion, groups that wait for something, groups that are done. One percentage hides which of the three is stuck.

## What to watch

| Alarm on | Because |
|---|---|
| Any message on the dead-letter queue | The writer met something it could not verify or finish |
| A run without an outcome after some minutes | A person must look at the group |
| A stored day that is late, or a backlog that grows | Suggestions stop, first quietly and then for every account |
| Findings or rows of one VPC close to their limit | The next plan of that Region fails |
| Notices that could not be sent | See [Tell somebody else](#tell-somebody-else) |
| Any write to the control table | Someone changed what the platform may do |
| Data scanned per day | A retry loop on a flow log costs real money |
| A certificate, token or subscription about to expire | The platform refuses when it cannot check, so an expired token looks like an outage |

## Pages for the people who run it

Four pages for the people who run the portal: which accounts need attention, how far the reading of traffic is, which traffic sources to review, and who still uses the ranges that must always stay open. All data is invented.

https://github.com/user-attachments/assets/cdf449cf-727d-4360-afcf-671c1f436cc7

| Accounts | Workers and reads |
|---|---|
| [![Admin page with twelve accounts in four groups: one open to anywhere, four too wide, six with nothing to tighten and one with no verdict yet](images/org-scale-admin-accounts.png)](images/org-scale-admin-accounts.png) | [![Status page headed 'Working. Nothing needs you.' One worker is reading a day of one account. Below, a list of accounts: the first has 12 of 30 days read and waits for its days, the next three are complete and planned](images/org-scale-admin-reader.png)](images/org-scale-admin-reader.png) |
| Every account, sorted by the worst thing found in its security groups, so you see where to look first. | What the workers are doing now, and for each account how many days of traffic are read and whether its recommendations are planned. |
| **Traffic sources** | **Always-keep ranges** |
| [![A list of seven traffic sources with why each is listed (looks like a port scan, from the internet, no known owner, new), what it reached, how much was let in or refused and when it was last seen](images/org-scale-admin-callers.png)](images/org-scale-admin-callers.png) | [![Page titled 'Who still uses the always-keep ranges', with three ranges across the top and, for the chosen range, a table of systems with counts for seen, cannot tell and not seen](images/org-scale-admin-always-keep.png)](images/org-scale-admin-always-keep.png) |
| The traffic sources somebody should look at, each with the reason it is listed, and the ones let in to production first. | For each range that must always keep access: where its traffic was seen, where the portal cannot tell, and where none was seen. |
