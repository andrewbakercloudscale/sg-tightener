"""The approval limit (sg_db.py approval-expiry): off by default; with it on, an approved request older than the
limit is withdrawn and what its approval wrote into desired is taken back out."""

from __future__ import annotations

import datetime as dt
import json

import pytest

import sg_db
import sg_remediate
from sg_db import IN, OUT, Refused, Store

ACCT, REGION = "111122223333", "eu-west-1"
ALICE, BOB = "arn:aws:iam::111122223333:user/alice (alice)", "arn:aws:iam::111122223333:user/bob (bob)"
HTTPS_VPC = (IN, "tcp", 443, 443, "10.0.0.0/16")
SSH_WIDE = (IN, "tcp", 22, 22, "10.0.0.0/8")
SSH_NARROW = (IN, "tcp", 22, 22, "10.1.2.0/24")
ALL_OUT = (OUT, "-1", -1, -1, "0.0.0.0/0")
START = {HTTPS_VPC: "vpc https", SSH_WIDE: "legacy ssh", ALL_OUT: ""}


def group(rules, name="web"):
    return {"name": name, "vpc": "vpc-1", "description": name, "rules": dict(rules)}


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "sg.db")
    with s:
        s.import_region(ACCT, REGION, {"sg-1": group(START), "sg-2": group({ALL_OUT: ""}, "db")}, "alice")
    yield s
    s.close()


def limit(store, days=14):
    with store:
        store.set_approval_max_age(days, ALICE, "approvals go stale")


def approved(store, changes, days_ago=0, proposer=ALICE, approver=BOB):
    """A request proposed and approved by two people, its approval ``days_ago`` days old."""
    with store:
        rid = store.propose(ACCT, REGION, proposer, "narrow ssh", "CHG-1", changes)
        store.decide(rid, approver, True)
    age(store, rid, days_ago)
    return rid


def age(store, rid, days_ago):
    then = (dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(days=days_ago)).isoformat()
    store.db.execute("UPDATE requests SET decided_at = ? WHERE id = ?", (then, rid))


def sweep(store):
    with store.region_lock(ACCT, REGION), store:
        return store.expire(ACCT, REGION, "reader")


def aws_now_holds(store, gid, rules):
    with store:
        store.synced(ACCT, REGION, gid, group(rules), "applier", "apply", "applied")


def desired(store, gid="sg-1"):
    return store.rules(ACCT, REGION, gid, "desired")


NARROW = [("sg-1", "remove", SSH_WIDE, ""), ("sg-1", "add", SSH_NARROW, "bastion")]


def test_with_no_limit_set_an_old_approval_stays_and_nothing_new_is_shown(store, capsys):
    rid = approved(store, NARROW, days_ago=400)
    assert store.approval_max_age() == 0
    assert sweep(store) == [] and store.overdue() == []
    (r,) = store.requests(rid=rid)
    assert r["status"] == "approved" and "expires_at" not in r
    assert SSH_NARROW in desired(store) and SSH_WIDE not in desired(store)
    assert "request-expired" not in [e["action"] for e in store.log()]
    sg_db.cmd_requests(sg_db._build_parser().parse_args(["requests"]), store)
    out = capsys.readouterr().out
    assert "approval" not in out.replace("approved", ""), out


def test_an_approval_past_the_limit_is_withdrawn_and_desired_is_put_back(store, caplog):
    limit(store)
    rid = approved(store, NARROW, days_ago=15)
    assert store.pending(ACCT, REGION) != []
    assert [r["id"] for r in store.overdue(ACCT, REGION)] == [rid]
    assert sweep(store) == [rid]
    assert f"request #{rid} expired" in caplog.text and "withdrawn, propose it again" in caplog.text, "a read's log says so"
    assert desired(store) == START, "desired is what it was before the approval, descriptions included"
    assert store.pending(ACCT, REGION) == [], "nothing of the withdrawn request is left to apply"
    (r,) = store.requests(rid=rid)
    assert r["status"] == "cancelled" and "expires_at" not in r
    assert "Approved by arn:aws:iam::111122223333:user/bob" in r["note"] and "Expired: not applied within 14 day(s)" in r["note"]
    log = store.log()
    (gone,) = [e for e in log if e["action"] == "request-expired"]
    assert gone["detail"]["request"] == rid and gone["detail"]["limit_days"] == 14 and gone["detail"]["approved_by"] == BOB
    assert [x["source"] for x in gone["detail"]["taken_out"]] == ["10.1.2.0/24"]
    assert [x["source"] for x in gone["detail"]["put_back"]] == ["10.0.0.0/8"]
    assert ("expired", "desired-changed") in [(e["origin"], e["action"]) for e in log]
    assert store.verify()[0]
    assert sweep(store) == [], "withdrawn once"


def test_an_approval_inside_the_limit_stays_and_says_when_it_runs_out(store, capsys):
    limit(store)
    rid = approved(store, NARROW, days_ago=13)
    assert sweep(store) == [] and store.overdue() == []
    (r,) = store.requests(rid=rid)
    assert r["status"] == "approved" and r["expires_at"] > sg_db._now()
    assert SSH_NARROW in desired(store)
    sg_db.cmd_requests(sg_db._build_parser().parse_args(["requests"]), store)
    assert f"the approval lasts until {r['expires_at']}" in capsys.readouterr().out


def test_the_limit_counts_from_the_approval_not_the_proposal(store):
    limit(store)
    rid = approved(store, NARROW, days_ago=1)
    store.db.execute("UPDATE requests SET at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (rid,))
    assert sweep(store) == []


def test_a_change_another_approved_request_also_asks_for_is_kept(store):
    limit(store)
    with store:  # both proposed before either is approved, so both list the add
        a = store.propose(ACCT, REGION, ALICE, "bastion", "", [("sg-1", "add", SSH_NARROW, "bastion")])
        b = store.propose(ACCT, REGION, ALICE, "bastion again", "", [("sg-1", "add", SSH_NARROW, "bastion")])
        store.decide(a, BOB, True)
        store.decide(b, BOB, True)
    age(store, a, 15)
    assert sweep(store) == [a]
    assert SSH_NARROW in desired(store), "request b is still approved and asks for it"
    assert store._request(b)["status"] == "approved" and store._request(a)["status"] == "cancelled"
    age(store, b, 15)
    assert sweep(store) == [b]
    assert SSH_NARROW not in desired(store), "nothing approved asks for it any more: it goes with the last request"
    assert store.pending(ACCT, REGION) == [] and desired(store) == START


def test_expiry_takes_back_only_what_this_approval_changed(store):
    """Two requests ask for the same rule; the second approval changes nothing because the first already put the
    rule in. When the second expires it must not take the rule out: it never put it in."""
    limit(store)
    with store:
        first = store.propose(ACCT, REGION, ALICE, "bastion", "", [("sg-1", "add", SSH_NARROW, "bastion")])
        second = store.propose(ACCT, REGION, ALICE, "bastion again", "", [("sg-1", "add", SSH_NARROW, "bastion")])
        store.decide(first, BOB, True)
    aws_now_holds(store, "sg-1", {**START, SSH_NARROW: "bastion"})
    with store:
        assert store.settle(ACCT, REGION) == [first]
        store.decide(second, BOB, True)
        store.observe(ACCT, REGION, {"sg-1": group(START), "sg-2": group({ALL_OUT: ""}, "db")}, "reader")  # removed by hand
    age(store, first, 1)  # its approval time may read a moment before its audit entry: it still stands, being applied
    age(store, second, 15)
    assert sweep(store) == [second]
    assert SSH_NARROW in desired(store), "the rule was there before this approval: an outside removal is not accepted by expiry"


def test_a_change_an_applied_request_also_asked_for_is_not_undone(store):
    """Three requests remove the same rule. The first to be approved made the change and then expired; the second
    was applied; someone put the rule back by hand. When the third expires, the rule must not come back into
    desired on the strength of the first one's lapsed approval: the applied request stands behind its removal."""
    limit(store)
    with store:
        p = store.propose(ACCT, REGION, ALICE, "drop wide ssh", "", [("sg-1", "remove", SSH_WIDE, "")])
        q = store.propose(ACCT, REGION, ALICE, "drop wide ssh too", "", [("sg-1", "remove", SSH_WIDE, "")])
        t = store.propose(ACCT, REGION, ALICE, "and a bastion", "", [("sg-1", "remove", SSH_WIDE, ""), ("sg-2", "add", SSH_NARROW, "")])
        for rid in (p, q, t):
            store.decide(rid, BOB, True)
    age(store, p, 15)
    assert sweep(store) == [p] and SSH_WIDE not in desired(store), "kept out for q and t"
    aws_now_holds(store, "sg-1", {HTTPS_VPC: "vpc https", ALL_OUT: ""})
    assert sweep(store) == [] and store._request(q)["status"] == "applied" and store._request(t)["status"] == "approved"
    with store:  # put back by hand: an outside change, recorded and left for a person
        store.observe(ACCT, REGION, {"sg-1": group(START), "sg-2": group({ALL_OUT: ""}, "db")}, "reader")
    age(store, t, 15)
    assert sweep(store) == [t]
    assert SSH_WIDE not in desired(store), "the applied request removed it: expiry does not accept the outside change"
    assert SSH_NARROW not in desired(store, "sg-2")


def test_a_request_aws_already_holds_in_part_is_not_withdrawn(store):
    """The old rule is gone from AWS and the add that replaces it failed. Withdrawing the add would leave the group
    with neither rule and nothing left to apply."""
    limit(store)
    rid = approved(store, NARROW, days_ago=30)
    aws_now_holds(store, "sg-1", {HTTPS_VPC: "vpc https", ALL_OUT: ""})  # the remove went through, the add did not
    assert sweep(store) == []
    assert store._request(rid)["status"] == "approved"
    assert store.pending(ACCT, REGION) == [("sg-1", "add", SSH_NARROW, "bastion")], "the repair is still there to apply"


def test_only_requests_that_will_be_withdrawn_are_named_as_overdue(store):
    limit(store)
    partly = approved(store, NARROW, days_ago=30)
    aws_now_holds(store, "sg-1", {HTTPS_VPC: "vpc https", ALL_OUT: ""})
    whole = approved(store, [("sg-2", "add", SSH_NARROW, "")], days_ago=30)
    assert [r["id"] for r in store.overdue()] == [whole], f"#{partly} is partly applied: it is not withdrawn"
    assert sweep(store) == [whole]


def test_a_request_aws_already_holds_in_full_is_applied_not_expired(store):
    limit(store)
    rid = approved(store, NARROW, days_ago=30)
    aws_now_holds(store, "sg-1", {HTTPS_VPC: "vpc https", ALL_OUT: "", SSH_NARROW: "bastion"})
    assert sweep(store) == []
    assert store._request(rid)["status"] == "applied"


def test_a_rule_a_later_request_put_back_is_left_alone(store):
    limit(store)
    old = approved(store, [("sg-1", "remove", SSH_WIDE, "")], days_ago=30)
    newer = approved(store, [("sg-1", "add", SSH_WIDE, "kept after all")], days_ago=1)
    assert sweep(store) == [old]
    assert desired(store)[SSH_WIDE] == "kept after all"
    assert store._request(newer)["status"] == "applied", "AWS never lost the rule, so the newer request is done"


def test_requests_for_other_groups_and_regions_are_untouched(store):
    limit(store)
    with store:
        store.import_region(ACCT, "us-east-1", {"sg-9": group({ALL_OUT: ""})}, "alice")
        far = store.propose(ACCT, "us-east-1", ALICE, "far", "", [("sg-9", "add", SSH_NARROW, "")])
        store.decide(far, BOB, True)
    age(store, far, 30)
    here = approved(store, [("sg-2", "add", SSH_NARROW, "")], days_ago=30)
    fresh = approved(store, [("sg-1", "add", SSH_NARROW, "")], days_ago=1)
    assert sweep(store) == [here]
    assert SSH_NARROW not in desired(store, "sg-2") and SSH_NARROW in desired(store, "sg-1")
    assert store._request(far)["status"] == "approved" and store._request(fresh)["status"] == "approved"
    assert SSH_NARROW in store.rules(ACCT, "us-east-1", "sg-9", "desired")


def test_with_approvals_off_the_limit_still_counts_from_the_proposal(store):
    limit(store)
    with store:
        store.set_approvals(False, ALICE, "one operator")
        rid = store.propose(ACCT, REGION, ALICE, "bastion", "", [("sg-1", "add", SSH_NARROW, "")])
    assert store._request(rid)["status"] == "approved"
    age(store, rid, 15)
    assert sweep(store) == [rid] and SSH_NARROW not in desired(store)


def test_an_approval_time_that_cannot_be_read_counts_as_past_the_limit(store):
    limit(store)
    rid = approved(store, [("sg-1", "add", SSH_NARROW, "")])
    store.db.execute("UPDATE requests SET decided_at = 'yesterday' WHERE id = ?", (rid,))
    assert sweep(store) == [rid]


def _block(store, days_ago):
    body = {"kind": "block", "cidr": "203.0.113.9/32", "subnets": ["subnet-1"]}
    with store:
        rid = store.db.execute("INSERT INTO requests (at, account, region, proposer, reason, ticket, changes, status) VALUES "
                               "(?, ?, ?, ?, 'block it', '', ?, 'pending') RETURNING id",
                               (sg_db._now(), ACCT, REGION, ALICE, json.dumps(body))).fetchone()[0]  # fmt: skip
        store.decide(rid, BOB, True)
        store.set_mode("*", "enforce", ALICE, "the test applies")
    age(store, rid, days_ago)
    return rid


class _Acls:
    """Just enough EC2 for a block: one ACL on the subnet, with an allow at 100."""

    def __init__(self):
        self.created = []

    def describe_network_acls(self, **_):
        return {"NetworkAcls": [{"NetworkAclId": "acl-1", "Associations": [{"SubnetId": "subnet-1"}],
                                 "Entries": [{"RuleNumber": 100, "RuleAction": "allow", "Egress": False}]}]}  # fmt: skip

    def create_network_acl_entry(self, **kw):
        self.created.append(kw)


def test_a_request_that_is_not_a_rule_change_expires_too_and_cannot_be_applied(store):
    limit(store)
    rid, ec2 = _block(store, days_ago=15), _Acls()
    with pytest.raises(sg_remediate.RemediateError, match=f"request #{rid} is cancelled: .*Expired: not applied within 14 day"):
        sg_remediate.apply_block(store, ec2, ACCT, rid, "carol")
    assert ec2.created == [], "nothing was sent to AWS"
    assert desired(store) == START
    assert "request-expired" in [e["action"] for e in store.log()]


def test_the_same_request_inside_the_limit_is_applied(store):
    limit(store)
    rid, ec2 = _block(store, days_ago=13), _Acls()
    assert sg_remediate.apply_block(store, ec2, ACCT, rid, "carol")["added"]
    assert len(ec2.created) == 1 and store._request(rid)["status"] == "applied"


def test_changing_the_limit_needs_a_reason_and_is_audited(store):
    with store, pytest.raises(Refused, match="reason"):
        store.set_approval_max_age(14, ALICE, " ")
    for bad in (-1, 3651, 10**9):  # a limit of millions of days would overflow every date it is added to
        with store, pytest.raises(Refused, match="number of days up to 3650"):
            store.set_approval_max_age(bad, ALICE, "why")
    store.db.execute("INSERT INTO meta (key, value) VALUES ('approval_max_age_days', '999999999')")  # written by hand
    assert store.approval_max_age() == 3650 and store.requests() == []
    store.db.execute("DELETE FROM meta WHERE key = 'approval_max_age_days'")
    limit(store, 14)
    limit(store, 14)  # no change: no second entry
    limit(store, 0)
    sets = [e["detail"] for e in store.log() if e["action"] == "approval-expiry-set"]
    assert sets == [{"days": 14, "before": 0}, {"days": 0, "before": 14}]
    assert store.approval_max_age() == 0


def test_the_command_shows_sets_and_clears_the_limit(store, monkeypatch, capsys):
    monkeypatch.setattr(sg_db, "_caller_actor", lambda args=None: ALICE)
    parse = sg_db._build_parser().parse_args
    assert sg_db.cmd_approval_expiry(parse(["approval-expiry"]), store) == 0
    assert "approved requests do not expire" in capsys.readouterr().out
    rid = approved(store, NARROW, days_ago=20)
    with pytest.raises(SystemExit, match="--reason"):
        sg_db.cmd_approval_expiry(parse(["approval-expiry", "14"]), store)
    with pytest.raises(SystemExit, match="number of days"):
        sg_db.cmd_approval_expiry(parse(["approval-expiry", "soon", "--reason", "x"]), store)
    assert sg_db.cmd_approval_expiry(parse(["approval-expiry", "14", "--reason", "stale approvals"]), store) == 0
    out = capsys.readouterr().out
    assert "for 14 day(s) after its approval" in out and f"1 approved request(s) are already past the limit (#{rid})" in out
    assert store._request(rid)["status"] == "approved", "setting the limit withdraws nothing by itself"
    assert sg_db.cmd_approval_expiry(parse(["approval-expiry", "off", "--reason", "back to none"]), store) == 0
    assert store.approval_max_age() == 0


def test_diff_says_which_changes_a_read_or_apply_will_withdraw(store, capsys):
    args = sg_db._build_parser().parse_args(["diff", "--region", REGION, "--account", ACCT])
    rid = approved(store, NARROW, days_ago=20)
    sg_db.cmd_diff(args, store)
    assert "approval limit" not in capsys.readouterr().out
    limit(store)
    sg_db.cmd_diff(args, store)
    assert f"request #{rid} is past the approval limit" in capsys.readouterr().out


def test_a_request_applied_long_before_does_not_keep_a_later_expired_change(store):
    """An old applied request once added the rule; it was removed since. A new request adds it again and expires:
    the rule comes out, because the old request was approved before this change was made."""
    limit(store)
    old = approved(store, [("sg-1", "add", SSH_NARROW, "bastion")])
    aws_now_holds(store, "sg-1", {**START, SSH_NARROW: "bastion"})
    assert sweep(store) == []
    gone = approved(store, [("sg-1", "remove", SSH_NARROW, "")])
    aws_now_holds(store, "sg-1", START)
    assert sweep(store) == [] and [store._request(i)["status"] for i in (old, gone)] == ["applied", "applied"]
    age(store, old, 100)
    again = approved(store, [("sg-1", "add", SSH_NARROW, "bastion")], days_ago=15)
    assert sweep(store) == [again]
    assert SSH_NARROW not in desired(store) and store.pending(ACCT, REGION) == []


def test_a_rule_nobody_approved_into_desired_is_left_alone(store):
    """The rule got into desired without an approval (a tool wrote it) while the request was pending, so the
    request's approval changed nothing. Its expiry has nothing of its own to take back."""
    limit(store)
    with store:
        rid = store.propose(ACCT, REGION, ALICE, "bastion", "", [("sg-1", "add", SSH_NARROW, "")])
        store.desire(ACCT, REGION, "sg-1", "sg_extend", "break-glass", add={SSH_NARROW: "break-glass"})
        store.decide(rid, BOB, True)
    age(store, rid, 15)
    assert sweep(store) == [rid]
    assert desired(store)[SSH_NARROW] == "break-glass"
