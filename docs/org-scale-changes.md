# Changes: from a request to a rule in AWS

Part of the [reference design for running sg-tightener across an organisation](org-scale-reference.md). It covers requests, approvals, the queue, the writer, and undo.

Assume that any one component can be wrong or compromised. The component that writes to AWS checks everything it can for itself.

## Kinds of change

Not every change carries the same risk, so not every change needs the same approval. This is an example to start from.

| Kind | What it is | Who approves | What it may add |
|---|---|---|---|
| Tighten | A suggestion of the planner: wide rules go, narrower ones may come | One person of the owning team, not the requester | Only what lies inside a rule the group already has |
| Narrow by hand | A person removes a rule or makes it smaller | The owning team, then the security team | The same |
| Open | A person adds a rule or makes it wider, or lets in a source seen in refused traffic | The owning team, then the security team | Within the opening guards |
| Undo, first day | Takes back a change the platform made | Nobody. One person in scope, with a reason | Only the rules which the change had removed |
| Undo, later | The same | As a tighten | The same |

- A narrowing by hand needs a second team because nobody measured it. The planner's suggestion rests on evidence, and a person's idea rests on what that person knows.
- Give opening a switch of its own per environment and per account. Many organisations will leave it off in production and keep their existing route for new access.
- The platform never starts a change by itself. A person asks for each one and presses Apply.

**Opening guards** hold for every rule an opening adds: a private source, TCP or UDP only, a limited number of ports (16), a limited range (/24 for a source seen in refused traffic, /16 for one written by hand), no IPv6 until you have designed for it, and a security group as the source only from the same account and VPC. For a source seen in refused traffic, the server builds the rule from the stored evidence, which the request names by key. It never takes that rule from the browser.

## Asking and approving

**The people who own the system decide.** Take the owner from a tag on the security group, and the owner's groups from your directory or service catalogue. A group without a tag follows whoever has access to its account. Store and compare directory groups by their immutable id, never by name, because whoever can create a group can choose its name.

- **Scope.** A person sees the groups of their own systems. Anything else answers 404, so "absent" and "not yours" look the same.
- **Production can need another group.** If your teams have a separate group for production access, ask for that one in production accounts, also when the catalogue names the everyday group.
- **Fix the approver groups when the request is made**, and store them with it. Refuse a request that nobody but the requester could approve.
- **Check at the moment of approval** that the approver is another person, is on that list, and is a member now. Read the directory, or ask for a fresh sign-in (15 minutes) and use the groups it brings. If neither works, refuse.
- **Ask for a note.** An approval without a reason tells the next reader nothing. Reject and Undo carry one too. Apply needs none, because it starts exactly what was approved.
- **An approval lasts a fixed time** (3 days), counted from the first one.
- **The portal decides how many approvals a change needs, never the browser.** It reads from the rules whether the change opens access, and knows from its own records whether the planner made it.

Scope by tag has a cost. Anyone who can tag a security group can move it into their own scope. Restrict who may set the owner tag, and have the writer refuse a change when the tag differs from the one on the request.

**Show the approver what may go wrong**, on the page where they press Approve:

- the traffic seen that the new rules would no longer let in, for a change by hand or a late undo;
- ports that only a scanner used, and that the change closes;
- the dates of the evidence and the time that was lost;
- that Terraform still declares the old rules, if you can tell;
- what else shares the group. A change to one group reaches every machine that carries it.

### Signing in

The portal keeps no user store. Sign-in goes through your OIDC provider with the authorisation code flow and PKCE. The API keeps an opaque session row on the server behind a host-only cookie, and the browser never holds an identity or access token. Every write checks a CSRF token and the `Origin` header.

Reading can use a session of some hours. Approve, Apply and Undo need a sign-in from the last few minutes, because group membership is only as fresh as the sign-in. Warn people before the session ends and renew it in the background, or they lose what they were typing.

## One hash binds what was approved

Each request changes one security group. When it is made, the API reads the group live and computes a hash over the requester, the approver groups, the target and its owner tag, a fingerprint of the group's current rules, the changes, the ticket reference and the reason. Approve and Apply carry that hash.

An approval then covers one exact change: the portal cannot attach it to another group, another set of rules or another reason. If anyone changes the group's rules between propose and apply, the live rules no longer match the fingerprint, and the writer refuses. Keep one file of test vectors in the portal's and the writer's repositories and fail either build when its output differs, because both must normalise rules the same way.

The hash has no key, so anyone who can build a message can compute it. It shows that a message agrees with itself and says nothing about who sent it.

## The queue between them

The portal never calls the writer, and the writer never calls back. An approved change crosses an SQS FIFO queue as one self-contained message: the change document, its hash, the requester, the approvers and the times. The writer needs no access to the portal's database.

- The queue policy lets one role send and one role receive.
- The message group is the security group (account, Region, group id). Undo has a lane of its own, so a failing change cannot hold up its own undo.
- Each message carries a deadline (15 minutes after Apply). The writer makes no AWS write after it plus a short margin (5 minutes).
- Failed messages go to a dead-letter queue that raises an alarm on any message. No platform role may delete from it.
- A lost message is not a lost change. The portal keeps the message as it was sent, and the sender sends it again when no outcome arrives. After the deadline that can only fetch the outcome, never start the change.
- SQS FIFO accepts a message whose deduplication id it saw in the last 5 minutes, and does not deliver it. To ask only for the outcome, send the same message with the same deduplication id, after its deadline and more than 5 minutes after the last send. Use a new deduplication id only to start the change again after the answer "waiting".

The queue does not prove who made a message. Whoever controls the sender can put anything on it, so the writer's own checks matter more than the queue.

## The writer

One small service holds the only role that can change a security group. It has a queue to receive from, a control table to read, a table of its own to write, a topic for notices, and one role to assume in each target account. It needs no database, no directory and no secrets. Keep it small enough for one reviewer to read in full.

**The role in the target account** is the backstop for the case where somebody goes around the queue. Deploy it only into accounts you have switched on. Allow only the security group rule actions and the describe calls. Trust only the writer's role.

**Before any write, the writer:**

- recomputes the request hash from the change document;
- checks the time, and that the approvals are present, in order, by different people and not too old;
- works out from the rules and its own live read whether the change opens access, and checks that it has the approvals for that. An undo is not an opening: it may only put back what the writer recorded. It needs one approval when the change is more than a day old, or when a later change was made on the group;
- reads the [control table](org-scale-operating.md#the-control-table), and reads it again before every single write;
- applies the caps;
- reads the group live: its rules must still match what was approved, and its owner tag must be unchanged. An undo accepts other changes on the group and looks only at the rules it puts back or takes out, or a rule added by hand during an incident would block it;
- checks that the group has room for the new rules before the old ones go;
- checks that nothing on an always-keep list loses access.

It refuses the whole message when one check fails, and records the reason in words the portal can show. A message it cannot verify at all (a wrong hash, an unknown schema) gets no record. It stays for the dead-letter queue, and the alarm there is the evidence.

**Hard refusals** hold whatever the approvals and switches say:

- a rule open to the internet, in any change, undo included. Count every public range of /16 or wider as open: `0.0.0.0/1` and `128.0.0.0/1` together are the whole internet;
- groups that a controller manages, such as those of EKS and its load balancer controller;
- an account outside the writer's own list;
- for an opening, anything outside the guards.

**Caps** limit the damage of a bad plan, a bad approval or a forged message. Example values: one change per group per day, 60 rules per change, 20 groups per account per hour, 100 groups per hour and 500 per day across all accounts. When a change meets an hourly or daily cap, the writer answers "waiting". Once the cap lifts, the sender sends a new message with a new deduplication id and a new deadline, if the approvals are still valid, and all checks are done again. Refuse a change over a cap that waiting cannot lift, such as the 60 rules. An undo in its first day is counted and never held back. The writer refuses to start when its configuration loosens a cap past the ceiling in its code.

### Add before remove

The writer replaces rules in this order: add the new ones, read them back until AWS shows them, wait (10 seconds), look once more, then remove the old ones. If the add or the read-back fails, it removes nothing. The usual failure part-way leaves the group wider than planned, with traffic still flowing. `sg_tightener.py apply` works the other way round: it revokes a group's old rules, authorises the new ones, and stops at the first error with a person there to run `revert`.

The read-back proves the API shows the rule. It does not prove that every interface applies it yet, and the AWS documentation puts no figure on that delay, so the wait is a judgement.

**Record each step before the next one starts**: the plan with the rules as they were, new rules in, new rules seen, old rules out, outcome. Take a lease on the group first, so two runs never mix. When a run dies, the next one reads the plan, compares it with the group, and can finish, start over or stop.

### Say what happened, also when you do not know

| Outcome | It means | What a person does |
|---|---|---|
| Applied | The last read shows the group exactly as planned | Nothing |
| Not applied, with a reason | Nothing changed in AWS | Fix the reason and ask again |
| Waiting | A cap was reached. It goes by itself later, if its approvals are still valid | Nothing, or ask again when they are not |
| Incomplete | The writer stopped part-way. New rules can be in, some old ones can be gone | Undo it, or close it and ask again |
| Unknown | The group moved, or AWS gave no clear answer | Look at the group in AWS |

- **Never send a write twice.** Turn off the SDK's own retries for the write calls: boto3 repeats a call after a lost connection by default. When AWS gives no clear answer, read the group. A repeat can make the platform's own change look like somebody else's.
- **An add without a clear answer is its own case.** The rule may be in the group. Record it as not confirmed, tell the person, and let undo take it off only when it is really there.
- **Alarm on a run without an outcome.** Send it to a person.
- After an applied outcome, check the group once more through a separate read path, such as the inventory.

## Always-keep lists

Some callers must never lose access: monitoring, a bastion, a just-in-time access gateway, or a vulnerability scanner that has to reach every host. They may connect once a month, so the flow log does not protect them. A scanner can be on this list and on the list of [approved scanners](org-scale-evidence.md#what-is-not-a-client). Then it keeps its access, and its traffic still does not count as a client.

- Keep one list of ranges with their ports, and one of security groups for callers that get a new address at each start. Change both through a reviewed pull request.
- Every suggestion leaves them in. If the change would take their access away, it adds a rule for them in the same request.
- The portal warns when somebody writes a change by hand that cuts one off, and the writer checks it again.
- If the list cannot be read, the writer removes no rule.
- Look at the lists from time to time. A range nobody has used for months is a hole you keep open on purpose.

## Watch what the change refuses

Read the refused traffic of the group's interfaces a few times in the first day (20 minutes, an hour, 6 hours, and the next morning when the office starts). Look for new connection attempts that the removed rules used to admit and that no rule admits now.

- **Tell a person. The platform never undoes a change on its own.** If it did so whenever something was refused, anyone who keeps knocking on a closed port could open the group.
- **Say how far you looked.** "Nothing was refused until 14:20" is a measurement. If part of the time could not be read, say which part.
- Leave out late answers to the host's own connections and approved scanners, and count them.
- Read only up to some minutes ago, because the last records are still on their way.
- This needs a flow log that records refused traffic (`ALL` or `REJECT`). Without one, say that nobody could look, and not that nothing was refused.

## Undo

The writer records which rules each change removed and added. Undo puts back what was removed and takes out what was added, from that record.

- **Inside a window (24 hours) one person in scope can undo alone**, with a reason. The person who sees the break doesn't have to wait for an approver.
- That holds only while the change is the latest one on its group. Otherwise one person could undo part of a later change that two people approved.
- After the window, or once a later change was made, an undo is an ordinary request with one approval.
- An undo closes other open requests on the group, because their fingerprint no longer fits.
- **Refuse an undo that would cut access off**: when it takes a new rule away while the old rule is neither in the group nor coming back, or when an always-keep address would lose its access.
- An incomplete change can be undone from what was recorded. An unknown one cannot. A person looks first.
- An undo never puts back a rule open to the internet, and the writer refuses the whole undo of a change that removed one. Somebody who still holds write access in the account does that, on purpose. Say so before such a rule goes. AWS may not track the connections of a rule open to everyone, so removing it can cut them at once.
- Undo has its own switch in the control table.

Choose the window with connection lifetimes in mind. Removing a rule does not end the tracked connections it allowed, and the default idle timeout for an established TCP connection is 5 days on most instance types. A connection that keeps sending never times out, so a break can show up late. A longer window lets one person fix a slow break. It also lengthens the time in which somebody could send a forged undo.

## Terraform that still declares the old rules

A pipeline that declares a group's old rules puts them back at its next apply, and no alarm goes off because an apply is normal. [Moving security groups out of Terraform](terraform.md) explains why one group cannot have two owners. For a platform with many teams, this order works:

1. **The platform changes the group first**, with the evidence and the approvals.
2. **The team takes the rules out of its code** in the same week. A `removed` block with `lifecycle { destroy = false }` makes Terraform forget a separate rule resource. Without that line it destroys the rule in AWS. The block does not work for an inline `ingress` block, or for one instance of a `for_each`. There, make the declared rules match the group. That is a stopgap, because the group still has two owners. The plan of the pull request must show no change to any rule.
3. **Look for rules that come back.** Compare the group with what the platform left there, for a few days after each change, and tell the team when a removed rule returns.

- Warn on the request page when the group's tags or the inventory show that Terraform manages it, and say which kind of declaration to look for. Inline `ingress` blocks, separate rule resources and a shared module each need a different edit.
- `terraform plan` on a pull request does not always show the return: a team that hasn't merged yet has the old rules on its main branch, and any other merge applies them.
- Give teams the exact edit. A tool that reads the change and writes the pull request saves more time here than anywhere else.

**Changes made outside the platform are recorded and never reverted.** During an incident somebody adds a rule by hand, and a platform that removes it makes the incident longer. Show it to the owner and to security, and let the next plan look at it.
