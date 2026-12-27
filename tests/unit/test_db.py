"""sg_db: the security group database, its desired/synced model and the hash-chained audit trail."""

from __future__ import annotations

import argparse
import json

import psycopg
import pytest

import sg_db
from sg_db import IN, OUT, Refused, Store
from tests.conftest import drop_connection as _drop

ACCT, REGION = "111122223333", "eu-west-1"
SSH_WORLD = (IN, "tcp", 22, 22, "0.0.0.0/0")
HTTPS_VPC = (IN, "tcp", 443, 443, "10.0.0.0/16")
ALL_OUT = (OUT, "-1", -1, -1, "0.0.0.0/0")


def group(rules, name="web", vpc="vpc-1"):
    return {"name": name, "vpc": vpc, "description": name, "rules": dict(rules)}


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "sg.db")
    with s:
        s.import_region(ACCT, REGION, {"sg-1": group({HTTPS_VPC: "vpc https", ALL_OUT: ""})}, "alice")
    yield s
    s.close()


def test_import_takes_every_rule_as_desired_and_synced(store):
    assert store.imported(ACCT, REGION)
    assert store.rules(ACCT, REGION, "sg-1", "desired") == store.rules(ACCT, REGION, "sg-1", "synced")
    assert store.pending(ACCT, REGION) == []
    with store, pytest.raises(Refused):
        store.import_region(ACCT, REGION, {}, "alice")


def test_each_location_is_its_own_database(tmp_path):
    a, b = Store(tmp_path / "a" / "sg.db"), Store(tmp_path / "b" / "sg.db")
    with a:
        a.import_region(ACCT, REGION, {"sg-1": group({HTTPS_VPC: ""})}, "alice")
    assert a.imported(ACCT, REGION) and not b.imported(ACCT, REGION)
    assert Store(tmp_path / "a" / "sg.db").imported(ACCT, REGION)  # the same location is the same data
    a.close()
    b.close()


def test_external_rule_is_recorded_and_apply_would_put_it_back(store):
    live = {"sg-1": group({HTTPS_VPC: "vpc https", ALL_OUT: "", SSH_WORLD: "temp"})}
    with store:
        ch = store.observe(ACCT, REGION, live, "reconciler", who=lambda g: "bob (console)")
    assert len(ch) == 1 and ch[0]["change"] == "rules changed" and ch[0]["changed_by"] == "bob (console)"
    assert store.pending(ACCT, REGION) == [("sg-1", "remove", SSH_WORLD, "temp")]
    last = store.log()[-1]
    assert (last["origin"], last["action"]) == ("external", "rules-changed")
    # seen once: reading AWS again records nothing new
    with store:
        assert store.observe(ACCT, REGION, live, "reconciler") == []


def test_adopt_keeps_the_external_change(store):
    live = {"sg-1": group({HTTPS_VPC: "vpc https", ALL_OUT: "", SSH_WORLD: ""})}
    with store:
        store.observe(ACCT, REGION, live, "r")
        with pytest.raises(Refused):
            store.adopt(ACCT, REGION, "carol", "")
        assert store.adopt(ACCT, REGION, "carol", "approved in CHG-9") == 1
    assert store.pending(ACCT, REGION) == []


def test_groups_created_and_deleted_outside(store):
    live = {"sg-2": group({}, name="new")}
    with store:
        ch = store.observe(ACCT, REGION, live, "r")
    assert {c["change"] for c in ch} == {"group created", "group deleted"}
    assert list(store.groups(ACCT, REGION)) == ["sg-2"]


def test_desire_needs_a_reason_and_a_known_group(store):
    with store:
        with pytest.raises(Refused):
            store.desire(ACCT, REGION, "sg-1", "alice", "  ", add={SSH_WORLD: ""})
        with pytest.raises(Refused):
            store.desire(ACCT, REGION, "sg-9", "alice", "why", add={SSH_WORLD: ""})
        d = store.desire(ACCT, REGION, "sg-1", "alice", "least privilege", "CHG-1", remove=[HTTPS_VPC],
                         add={(IN, "tcp", 443, 443, "10.0.1.0/24"): "api"})
    assert len(d["added"]) == 1 and len(d["removed"]) == 1
    assert [(op, r) for _, op, r, _ in store.pending(ACCT, REGION)] == [  # the narrow rule first, then the wide goes
        ("add", (IN, "tcp", 443, 443, "10.0.1.0/24")), ("remove", HTTPS_VPC)]
    assert store.log()[-1]["ticket"] == "CHG-1"


def test_adds_wait_for_room_and_over_the_limit_is_refused(store, monkeypatch):
    monkeypatch.setattr(sg_db, "rule_limit", lambda: 3)
    narrow = [(IN, "tcp", 443, 443, f"10.0.{i}.0/24") for i in range(3)]
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "least privilege", remove=[HTTPS_VPC], add={r: "" for r in narrow})
    # one inbound rule held, limit 3: two adds fit before the removal, the third only after it
    assert [(op, r[4]) for _, op, r, _ in store.pending(ACCT, REGION)] == [
        ("add", "10.0.0.0/24"), ("add", "10.0.1.0/24"), ("remove", "10.0.0.0/16"), ("add", "10.0.2.0/24")]
    assert store.over_limit(ACCT, REGION) == []
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "more", add={(IN, "tcp", 443, 443, "10.0.9.0/24"): ""})
    assert store.over_limit(ACCT, REGION) == ["sg-1: 4 inbound rules wanted, the limit is 3"]



def test_failed_transaction_leaves_no_trace(store):
    before = len(store.log())
    with pytest.raises(RuntimeError), store:
        store.desire(ACCT, REGION, "sg-1", "alice", "why", add={SSH_WORLD: ""})
        raise RuntimeError("boom")
    assert len(store.log()) == before and store.pending(ACCT, REGION) == []


@pytest.mark.parametrize("rid", [0, 0.0, None, ""])
def test_request_zero_is_no_request_not_the_newest_one(store, monkeypatch, rid):
    add = (IN, "tcp", 8443, 8443, "10.1.0.0/24")
    with store:
        real = store.propose(ACCT, REGION, "alice", "admin port", "", [("sg-1", "add", add, "admin")])
    before = len(store.log())
    for act in (lambda: store.decide(rid, "bob", True), lambda: store.decide(rid, "bob", False, "no"),
                lambda: store.cancel(rid, "alice"), lambda: store._request(rid)):  # fmt: skip
        with store, pytest.raises(Refused, match="no change request"):
            act()
    # the command line: approve, reject, cancel and asset-apply all look the request up the same way
    monkeypatch.setattr(sg_db, "_caller_actor", lambda args: "bob")
    for cmd in ("approve", "reject", "cancel"):
        with pytest.raises(Refused, match="no change request"):
            sg_db.cmd_decide(argparse.Namespace(cmd=cmd, id=rid, note="no"), store)
    with pytest.raises(Refused, match="no change request"):
        sg_db.cmd_asset_apply(argparse.Namespace(id=rid), store)
    assert store._request(real)["status"] == "pending" and store.pending(ACCT, REGION) == []
    assert len(store.log()) == before, "nothing in the audit trail for a request that does not exist"
    assert [r["id"] for r in store.requests()] == [real], "no filter still lists every request"


WEB_8443, WEB_8444, WEB_8445 = ((IN, "tcp", p, p, "10.0.0.0/16") for p in (8443, 8444, 8445))


def _nothing_kept(store, entries):
    assert store.pending(ACCT, REGION) == [] and len(store.log()) == entries and store.verify()[0]


def test_a_connection_lost_inside_a_transaction_commits_none_of_it(store):
    before = len(store.log())
    with pytest.raises(psycopg.OperationalError), store:
        store.desire(ACCT, REGION, "sg-1", "alice", "first", add={WEB_8443: ""})
        _drop(store.db)
        store.desire(ACCT, REGION, "sg-1", "alice", "second", add={WEB_8444: ""})
    _nothing_kept(store, before)
    with store:  # the same store carries on, on a new connection
        store.desire(ACCT, REGION, "sg-1", "alice", "third", add={WEB_8445: ""})
    assert store.pending(ACCT, REGION) == [("sg-1", "add", WEB_8445, "")] and store.verify()[0]


def test_a_block_that_carries_on_after_losing_its_connection_still_commits_nothing(store):
    before = len(store.log())
    with pytest.raises(psycopg.OperationalError), store:
        store.desire(ACCT, REGION, "sg-1", "alice", "first", add={WEB_8443: ""})
        _drop(store.db)
        with pytest.raises(psycopg.OperationalError):
            store.desire(ACCT, REGION, "sg-1", "alice", "second", add={WEB_8444: ""})
        with pytest.raises(psycopg.OperationalError, match="closed"):  # and no later statement gets a new connection
            store.desire(ACCT, REGION, "sg-1", "alice", "third", add={WEB_8445: ""})
        # the block ends without an error of its own: the commit must not report success
    _nothing_kept(store, before)


def test_a_block_whose_last_statement_ran_before_the_connection_was_lost_does_not_look_saved(store):
    before = len(store.log())
    with pytest.raises(psycopg.OperationalError), store:
        store.desire(ACCT, REGION, "sg-1", "alice", "first", add={WEB_8443: ""})
        _drop(store.db)
    _nothing_kept(store, before)


def test_a_failing_block_reports_its_own_error_when_the_connection_is_lost_too(store):
    before = len(store.log())
    with pytest.raises(Refused, match="not this one"), store:
        store.desire(ACCT, REGION, "sg-1", "alice", "first", add={WEB_8443: ""})
        _drop(store.db)
        raise Refused("not this one")
    _nothing_kept(store, before)


def test_a_connection_lost_between_transactions_is_replaced(store):
    _drop(store.db)
    assert store.imported(ACCT, REGION)  # a statement on its own
    _drop(store.db)
    with store:  # and the start of a transaction
        store.desire(ACCT, REGION, "sg-1", "alice", "after a restart", add={WEB_8443: ""})
    assert store.pending(ACCT, REGION) == [("sg-1", "add", WEB_8443, "")] and store.verify()[0]


def test_a_writer_that_loses_its_connection_cannot_fork_the_audit_trail(store, tmp_path):
    other = Store(tmp_path / "sg.db")
    entries = len(store.log())
    try:
        with pytest.raises(psycopg.OperationalError), store:
            _drop(store.db)
            with other:  # another writer takes the lock the lost connection held, and writes the next entry
                other.desire(ACCT, REGION, "sg-1", "bob", "the other writer", add={WEB_8444: ""})
                store.audit("alice", "tool", "test", ACCT, REGION, "sg-1", {}, "outside the lock")
    finally:
        other.close()
    assert len(store.log()) == entries and store.verify()[0], "neither entry: the outer block failed inside the inner"
    with other:
        other.desire(ACCT, REGION, "sg-1", "bob", "the other writer", add={WEB_8444: ""})
    assert store.verify() == (True, entries + 1, "")


def test_audit_trail_is_append_only_and_hash_chained(store, tmp_path):
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "why", add={SSH_WORLD: ""})
    assert store.verify() == (True, 2, "")
    for sql in ("UPDATE audit SET actor = 'mallory'", "DELETE FROM audit WHERE seq = 1"):
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            store.db.execute(sql)
    # someone who drops the trigger to edit an entry is still caught by the chain
    store.db.execute("DROP TRIGGER audit_append_only_u ON audit")
    store.db.execute("UPDATE audit SET reason = 'nothing to see' WHERE seq = 2")
    ok, _, why = store.verify()
    assert not ok and "changed after it was written" in why


def test_removed_entry_breaks_the_chain(store):
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "one", add={SSH_WORLD: ""})
        store.desire(ACCT, REGION, "sg-1", "alice", "two", remove=[SSH_WORLD])
    store.db.execute("DROP TRIGGER audit_append_only_d ON audit")
    store.db.execute("DELETE FROM audit WHERE seq = 2")
    ok, _, why = store.verify()
    assert not ok and "removed or reordered" in why


def test_rules_from_permissions_covers_every_source_kind():
    perms = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
              "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "ops"}],
              "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
              "PrefixListIds": [{"PrefixListId": "pl-1"}],
              "UserIdGroupPairs": [{"GroupId": "sg-a", "UserId": ACCT}, {"GroupId": "sg-b", "UserId": "999"}]},
             {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    rules = sg_db.rules_from_permissions(perms, IN, ACCT)
    assert set(rules) == {(IN, "tcp", 22, 22, s) for s in ("10.0.0.0/8", "::/0", "pl-1", "sg-a", "999/sg-b")} | {
        (IN, "-1", -1, -1, "0.0.0.0/0")}
    assert rules[(IN, "tcp", 22, 22, "10.0.0.0/8")] == "ops"
    # and back again
    assert sg_db.to_permission((IN, "tcp", 22, 22, "999/sg-b")) == {
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": [{"GroupId": "sg-b", "UserId": "999"}]}
    assert "FromPort" not in sg_db.to_permission(ALL_OUT)


@pytest.mark.parametrize("argv, want", [
    (["aws", "ec2", "revoke-security-group-ingress", "--region", "eu-west-1", "--group-id", "sg-1",
      "--ip-permissions", "IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0},{CidrIp=10.0.0.0/8}]"],
     ("revoke", IN, "eu-west-1", {(IN, "tcp", 22, 22, "0.0.0.0/0"), (IN, "tcp", 22, 22, "10.0.0.0/8")})),
    (["authorize-security-group-egress", "--group-id", "sg-1", "--ip-permissions",
      '[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"52.1.0.0/16"}]}]'],
     ("authorize", OUT, "", {(OUT, "tcp", 443, 443, "52.1.0.0/16")})),
    (["aws", "ec2", "authorize-security-group-ingress", "--group-id", "sg-1", "--protocol", "tcp",
      "--port", "8000-8100", "--cidr", "10.1.0.0/16"],
     ("authorize", IN, "", {(IN, "tcp", 8000, 8100, "10.1.0.0/16")})),
])
def test_parse_command(argv, want):
    c = sg_db.parse_command(argv)
    assert (c["verb"], c["direction"], c["region"], set(sg_db.rules_from_permissions(c["perms"], c["direction"]))) == want


def test_parse_command_rule_ids_and_refusals():
    c = sg_db.parse_command(["aws", "ec2", "revoke-security-group-ingress", "--group-id", "sg-1",
                             "--security-group-rule-ids", "sgr-1", "sgr-2"])
    assert c["rule_ids"] == ["sgr-1", "sgr-2"] and c["perms"] == []
    for bad in (["aws", "ec2", "delete-security-group", "--group-id", "sg-1"],
                ["revoke-security-group-ingress", "--group-id", "sg-1"],
                ["revoke-security-group-ingress", "--protocol", "tcp", "--port", "22", "--cidr", "1.2.3.4/32"]):
        with pytest.raises(ValueError):
            sg_db.parse_command(bad)


def _plan(store, limit, monkeypatch):
    monkeypatch.setattr(sg_db, "rule_limit", lambda: limit)
    narrow = [(IN, "tcp", 443, 443, f"10.0.{i}.0/24") for i in range(3)]
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "least privilege", remove=[HTTPS_VPC], add={r: "" for r in narrow})
    return narrow


def test_remove_first_leaves_the_gap_it_says(store, monkeypatch):
    _plan(store, 60, monkeypatch)
    assert [op for _, op, _, _ in store.pending(ACCT, REGION, strategy="remove-first")] == ["remove", "add", "add", "add"]


def test_room_removes_least_impact_first(store, monkeypatch):
    monkeypatch.setattr(sg_db, "rule_limit", lambda: 2)
    wide, small, kept = (IN, "tcp", 443, 443, "10.0.0.0/16"), (IN, "tcp", 22, 22, "10.9.9.9/32"), (IN, "tcp", 443, 443, "10.0.5.0/24")
    with store:
        store.import_region(ACCT, "eu-west-2", {"sg-2": group({wide: "", small: ""})}, "alice")
        store.desire(ACCT, "eu-west-2", "sg-2", "alice", "narrow", remove=[wide, small], add={kept: ""})
    # full group: one must go before the add. The /32 lets in fewer addresses than the /16, so it goes first,
    # and the /16 (whose traffic the new /24 does not cover) only after the add
    assert [(op, r[4]) for _, op, r, _ in store.pending(ACCT, "eu-west-2", strategy="room")] == [
        ("remove", "10.9.9.9/32"), ("add", "10.0.5.0/24"), ("remove", "10.0.0.0/16")]
    # with flow-log hits, the rule that carried fewer flows goes first, whatever its width
    hits = {sg_db.hit_key("sg-2", wide): (0, None), sg_db.hit_key("sg-2", small): (500, 1.0)}
    assert [(op, r[4]) for _, op, r, _ in store.pending(ACCT, "eu-west-2", strategy="room", hits=hits)] == [
        ("remove", "10.0.0.0/16"), ("add", "10.0.5.0/24"), ("remove", "10.9.9.9/32")]
    # a rule with no evidence goes after one known to carry traffic
    hits = {sg_db.hit_key("sg-2", wide): (3, 1.0)}
    assert [r[4] for _, op, r, _ in store.pending(ACCT, "eu-west-2", strategy="room", hits=hits)][0] == "10.0.0.0/16"


def test_bridge_adds_every_new_rule_first_and_no_rule_of_its_own(store, monkeypatch):
    narrow = _plan(store, 60, monkeypatch)
    assert [(op, r[4]) for _, op, r, _ in store.pending(ACCT, REGION, strategy="bridge")] == [
        *[("add", r[4]) for r in narrow], ("remove", "10.0.0.0/16")]
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "more", add={(IN, "tcp", 443, 443, "10.1.0.0/24"): ""})
    # a new source outside the old rule: it used to add 10.0.0.0/15 here, a rule spanning them all that nobody asked for
    assert [(op, r[4]) for _, op, r, _ in store.pending(ACCT, REGION, strategy="bridge")] == [
        *[("add", r[4]) for r in narrow], ("add", "10.1.0.0/24"), ("remove", "10.0.0.0/16")]


def test_no_strategy_adds_a_rule_that_is_not_wanted(store, monkeypatch):
    """Two private ranges on one port: the smallest block spanning them is 0.0.0.0/0, which bridge used to add."""
    monkeypatch.setattr(sg_db, "rule_limit", lambda: 60)
    old = [(IN, "tcp", 443, 443, "10.0.0.0/8"), (IN, "tcp", 443, 443, "172.16.0.0/12")]
    new = [(IN, "tcp", 443, 443, "10.4.2.0/24"), (IN, "tcp", 443, 443, "172.16.5.0/24")]
    with store:
        store.import_region(ACCT, "eu-west-2", {"sg-2": group({r: "" for r in old})}, "alice")
        store.desire(ACCT, "eu-west-2", "sg-2", "alice", "narrow", remove=old, add={r: "" for r in new})
    for strategy in sg_db.APPLY_STRATEGIES:
        got = store.pending(ACCT, "eu-west-2", strategy=strategy)
        assert sorted(r for _, op, r, _ in got if op == "add") == new, strategy
        assert sorted(r for _, op, r, _ in got if op == "remove") == old, strategy
    assert [op for _, op, _, _ in store.pending(ACCT, "eu-west-2", strategy="bridge")] == ["add", "add", "remove", "remove"]


def test_bridge_is_refused_only_for_new_rules_that_do_not_fit(store, monkeypatch):
    old, more = (OUT, "tcp", 443, 443, "10.0.0.0/16"), (OUT, "tcp", 443, 443, "10.0.5.0/24")
    with store:
        store.import_region(ACCT, "eu-west-2", {"sg-2": group({old: "", HTTPS_VPC: "", SSH_WORLD: ""})}, "alice")
        store.desire(ACCT, "eu-west-2", "sg-2", "alice", "tidy", remove=[SSH_WORLD])
    monkeypatch.setattr(sg_db, "rule_limit", lambda: 1)  # the group holds more than the limit and adds nothing
    assert [(op, r) for _, op, r, _ in store.pending(ACCT, "eu-west-2", strategy="bridge")] == [("remove", SSH_WORLD)]
    with store:
        store.desire(ACCT, "eu-west-2", "sg-2", "alice", "narrow", remove=[old], add={more: ""})
    monkeypatch.setattr(sg_db, "rule_limit", lambda: 2)  # exactly the room the outbound add needs
    assert [(op, r) for _, op, r, _ in store.pending(ACCT, "eu-west-2", strategy="bridge")] == [
        ("remove", SSH_WORLD), ("add", more), ("remove", old)]
    monkeypatch.setattr(sg_db, "rule_limit", lambda: 1)  # outbound is held to it too
    with pytest.raises(Refused, match=r"1 to add; it holds 1, the limit is 1\). Choose .* \(room\) or .* \(remove-first\)"):
        store.pending(ACCT, "eu-west-2", strategy="bridge")


def test_a_tool_change_is_made_to_desired_and_nothing_else_is(store):
    """sg_extend and revert run with changes still waiting: recording theirs must not settle the others."""
    waiting, own = (IN, "tcp", 5432, 5432, "10.4.1.0/24"), (IN, "tcp", 8443, 8443, "10.9.0.0/16")
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "app subnet", add={waiting: "app"})  # not applied yet
        store.observe(ACCT, REGION, {"sg-1": group({HTTPS_VPC: "vpc https", ALL_OUT: "", SSH_WORLD: "temp"})}, "reconciler")
        # the tool adds one rule and removes one
        store.synced(ACCT, REGION, "sg-1", group({ALL_OUT: "all", SSH_WORLD: "temp", own: "break-glass"}), "alice",
                     "sg_extend", "authorize-security-group-ingress", desired_too=True)  # fmt: skip
    # a rule wanted and held takes the description AWS has for it, as it always did
    assert store.rules(ACCT, REGION, "sg-1", "desired") == {ALL_OUT: "all", own: "break-glass", waiting: "app"}
    assert sorted(store.pending(ACCT, REGION)) == [("sg-1", "add", waiting, "app"), ("sg-1", "remove", SSH_WORLD, "temp")]
    # a caller that could not read what changed outside names its own rules: the others it finds stay unwanted
    other = (IN, "tcp", 3389, 3389, "0.0.0.0/0")
    with store:
        store.synced(ACCT, REGION, "sg-1", group({ALL_OUT: "all", SSH_WORLD: "temp", other: "", HTTPS_VPC: "back"}),
                     "alice", "sg_extend", "authorize-security-group-ingress", desired_too=True, only=[HTTPS_VPC, own])  # fmt: skip
    assert store.rules(ACCT, REGION, "sg-1", "desired") == {ALL_OUT: "all", HTTPS_VPC: "back", waiting: "app"}
    # ... and are left for the next read to record as the outside change they are
    assert store.rules(ACCT, REGION, "sg-1", "synced") == {ALL_OUT: "all", SSH_WORLD: "temp", HTTPS_VPC: "back"}
    assert [r["source"] for r in store.log()[-1]["detail"]["added"] + store.log()[-1]["detail"]["removed"]] == [
        "10.0.0.0/16", "10.9.0.0/16"]
    with store:  # a call that names no rule of its own changes nothing
        store.synced(ACCT, REGION, "sg-1", group({other: ""}), "alice", "sg_extend", "x", desired_too=True, only=[])
    assert store.rules(ACCT, REGION, "sg-1", "synced") == {ALL_OUT: "all", SSH_WORLD: "temp", HTTPS_VPC: "back"}
    assert store.rules(ACCT, REGION, "sg-1", "desired") == {ALL_OUT: "all", HTTPS_VPC: "back", waiting: "app"}
    with store:  # a rule it names is wanted once AWS holds it, even one the database held and was about to remove
        store.synced(ACCT, REGION, "sg-1", group({ALL_OUT: "all", SSH_WORLD: "now mine", HTTPS_VPC: "back"}), "alice",
                     "sg_extend", "x", desired_too=True, only=[SSH_WORLD])  # fmt: skip
    assert store.rules(ACCT, REGION, "sg-1", "desired")[SSH_WORLD] == "now mine"
    with store:  # a group the database has not seen is taken whole: there is no last read to keep the rest as
        store.synced(ACCT, REGION, "sg-9", group({own: "", other: ""}), "alice", "sg_extend", "x", desired_too=True, only=[own])
    assert set(store.rules(ACCT, REGION, "sg-9", "desired")) == set(store.rules(ACCT, REGION, "sg-9", "synced")) == {own, other}
    with store:  # and one that is gone is recorded as gone, with the rules it had
        gone = store.synced(ACCT, REGION, "sg-9", None, "alice", "sg_extend", "x", desired_too=True, only=[own])
    assert len(gone["removed"]) == 2 and "sg-9" not in store.groups(ACCT, REGION)


def test_bridge_without_room_is_refused(store, monkeypatch):
    _plan(store, 4, monkeypatch)
    with store:
        store.desire(ACCT, REGION, "sg-1", "alice", "more", add={(IN, "tcp", 443, 443, "10.1.0.0/24"): ""})
    with pytest.raises(Refused, match="bridge"):
        store.pending(ACCT, REGION, strategy="bridge")


def test_one_person_in_another_role_or_account_cannot_approve_their_own_request(store):
    admin = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123abcd/alice@example.com (alice)"
    same = ["arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ReadOnly_4567efgh/Alice@example.com",
            "arn:aws:sts::444455556666:assumed-role/AWSReservedSSO_Admin_0123abcd/alice@example.com"]  # fmt: skip
    with store:
        rid = store.propose(ACCT, REGION, admin, "ssh for the jump host", "CHG-1", [("sg-1", "add", SSH_WORLD, "")])
    for actor in [admin, *same]:
        with store, pytest.raises(Refused, match=r"the same person .*\(alice@example\.com\): a different person"):
            store.decide(rid, actor, True)
    assert sg_db.person("arn:aws:iam::111122223333:user/ops/Alice") == "111122223333:user/alice"
    assert sg_db.person("arn:aws:iam::444455556666:user/alice") != sg_db.person("arn:aws:iam::111122223333:user/alice")
    with store:
        store.decide(rid, same[0].replace("Alice", "bob"), True)
    assert store._request(rid)["status"] == "approved"


def test_a_rule_removed_and_added_in_one_request_is_left_as_it_is(store):
    """plan without a floor can give a rule back as its own replacement: revoked and authorised. Judged one at a
    time, the add of a rule still wanted was dropped and the removal kept, so the request took the rule away (#93).
    The console's Remediate can send the same pair."""
    https = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}
    plan = {"schema": "sg-tightener.plan/v1", "groups": [{
        "group_id": "sg-1", "revoke": [{**https, "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}],
        "authorise": [{**https, "IpRanges": [{"CidrIp": "10.0.0.0/16", "Description": "sg-tightener evidence-based"},
                                             {"CidrIp": "10.9.0.0/24", "Description": "sg-tightener evidence-based"}]}]}]}
    with store:
        rid = store.propose(ACCT, REGION, "alice", "from a plan", "", sg_db.plan_changes(plan, ACCT))
        assert store.propose(ACCT, REGION, "alice", "remediate", "",
                             [("sg-1", "remove", HTTPS_VPC, ""), ("sg-1", "add", HTTPS_VPC, "")]) is None
    (req,) = store.requests(rid=rid)
    assert [(c["op"], c["rule"]["source"]) for c in req["changes"]] == [("add", "10.9.0.0/24")]


def _p(proto, lo, hi, source):
    return (IN, proto, lo, hi, source)


def _https(source):
    return _p("tcp", 443, 443, source)


def _since(store, how, *changes):
    """What happened to sg-1 after a plan was made: approved changes, still waiting to be applied or applied."""
    with store:
        store.set_approvals(False, "bob", "one person in this test")
        store.propose(ACCT, REGION, "bob", "changed since", "", [("sg-1", op, r, "") for op, r in changes])
        if how == "applied":
            store.synced(ACCT, REGION, "sg-1", group(store.rules(ACCT, REGION, "sg-1", "desired")), "bob", "tool", "applied")
            store.settle(ACCT, REGION)
        store.set_approvals(True, "bob", "and on again")


def _propose(store, *changes):
    with store:
        rid = store.propose(ACCT, REGION, "alice", "from an older plan", "", [("sg-1", op, r, "") for op, r in changes])
    (req,) = store.requests(rid=rid)
    return sorted((c["op"], c["rule"]["source"]) for c in req["changes"]), req["reason"]


@pytest.mark.parametrize("how", ["approved", "applied"])
def test_what_replaces_a_rule_taken_out_since_the_plan_is_left_out(store, how, caplog):
    """The removal had nothing left to remove and was dropped, and the narrower rule was still added: access taken
    away on purpose came back for the clients the plan had seen (#126)."""
    _since(store, how, ("add", _https("10.0.9.9/32")))  # wanted already: not one of those left out
    _since(store, how, ("remove", HTTPS_VPC))
    out = (OUT, "-1", -1, -1, "10.9.0.0/16")
    old = [("remove", HTTPS_VPC), ("add", _https("10.0.7.7/32")), ("add", _https("10.0.8.0/24")), ("add", _https("10.0.9.9/32"))]
    got, reason = _propose(store, *old, ("remove", ALL_OUT), ("add", out), ("add", _https("192.168.0.9/32")))
    assert got == [("add", "10.9.0.0/16"), ("add", "192.168.0.9/32"), ("remove", "0.0.0.0/0")]
    assert "2 new rule(s) left out" in reason and "10.0.7.7/32" in caplog.text
    n = len(store.requests())
    with store, pytest.raises(Refused, match="no longer wanted.* its removal is approved.* add a rule for them"):
        store.propose(ACCT, REGION, "alice", "from an older plan", "", [("sg-1", op, r, "") for op, r in old])
    assert len(store.requests()) == n


@pytest.mark.parametrize("held, since, asked, want", [
    # still let in by another rule the request narrows
    ([_https("10.0.7.0/24")], [("remove", HTTPS_VPC)],
     [("remove", HTTPS_VPC), ("remove", _https("10.0.7.0/24")), ("add", _https("10.0.7.7/32"))],
     [("add", "10.0.7.7/32"), ("remove", "10.0.7.0/24")]),
    # sg_compact: one block for two rules, of which one went: the other keeps its own rule
    ([_https("10.1.0.0/25"), _https("10.1.0.128/25")], [("remove", _https("10.1.0.0/25"))],
     [("remove", _https("10.1.0.0/25")), ("remove", _https("10.1.0.128/25")), ("add", _https("10.1.0.0/24")), ("add", SSH_WORLD)],
     [("add", "0.0.0.0/0")]),
    # sg_tightener: wider in addresses and narrower in ports than the rule still there, so it covers neither that nor is covered
    ([_p("tcp", 8000, 9000, "10.2.4.0/23"), _p("tcp", 8000, 9000, "10.0.0.0/8")], [("remove", _p("tcp", 8000, 9000, "10.0.0.0/8"))],
     [("remove", _p("tcp", 8000, 9000, "10.0.0.0/8")), ("remove", _p("tcp", 8000, 9000, "10.2.4.0/23")),
      ("add", _p("tcp", 8443, 8443, "10.2.0.0/16")), ("add", SSH_WORLD)], [("add", "0.0.0.0/0")]),
    # a rule given back as it is, for clients a wider one lets in: gone since, it is a new rule, or they were cut off
    ([_https("10.6.0.0/16"), _https("10.6.2.0/23")], [("remove", _https("10.6.2.0/23"))],
     [("remove", _https("10.6.0.0/16")), ("remove", _https("10.6.2.0/23")), ("add", _https("10.6.2.0/23"))],
     [("add", "10.6.2.0/23"), ("remove", "10.6.0.0/16")]),
    # all traffic taken out: a rule for one port of it, in a block that is wider
    ([_p("-1", -1, -1, "10.3.0.0/24")], [("remove", _p("-1", -1, -1, "10.3.0.0/24"))],
     [("remove", _p("-1", -1, -1, "10.3.0.0/24")), ("add", _p("udp", 53, 53, "10.3.0.0/23")), ("add", _https("10.9.0.7/32"))], [("add", "10.9.0.7/32")]),
    # ICMP: a type is no range, so the rule for type 3 does not let ping in
    ([_p("icmp", 8, -1, "10.4.0.0/16"), _p("icmp", 3, -1, "10.4.0.0/16")], [("remove", _p("icmp", 8, -1, "10.4.0.0/16"))],
     [("remove", _p("icmp", 8, -1, "10.4.0.0/16")), ("add", _p("icmp", 8, -1, "10.4.0.7/32")),
      ("remove", _p("icmp", 3, -1, "10.4.0.0/16")), ("add", _p("icmp", 3, -1, "10.4.0.8/32"))], [("add", "10.4.0.8/32"), ("remove", "10.4.0.0/16")]),
    # another protocol, another port and another direction are not what was taken out
    ([_p("tcp", 80, 80, "10.5.0.0/16")], [("remove", _p("tcp", 80, 80, "10.5.0.0/16"))],
     [("remove", _p("tcp", 80, 80, "10.5.0.0/16")), ("add", _p("udp", 80, 80, "10.5.0.1/32")), ("add", _p("tcp", 81, 81, "10.5.0.2/32")),
      ("add", (OUT, "tcp", 80, 80, "10.5.0.3/32")), ("add", _p("tcp", 80, 80, "2001:db8::/64"))],
     [("add", "10.5.0.1/32"), ("add", "10.5.0.2/32"), ("add", "10.5.0.3/32"), ("add", "2001:db8::/64")]),
    # approved, not applied yet: narrowed, not retired, and a newer read saw one more client
    ([], [("remove", HTTPS_VPC), ("add", _https("10.0.7.7/32"))],
     [("remove", HTTPS_VPC), ("add", _https("10.0.7.7/32")), ("add", _https("10.0.7.8/32"))], [("add", "10.0.7.8/32")]),
    # the same with narrower ports in a block that is wider than the rule's own
    ([_p("tcp", 8000, 9000, "10.2.4.0/23")], [("remove", _p("tcp", 8000, 9000, "10.2.4.0/23")), ("add", _p("tcp", 8443, 8443, "10.2.0.0/16"))],
     [("remove", _p("tcp", 8000, 9000, "10.2.4.0/23")), ("add", _p("tcp", 8443, 8443, "10.2.0.0/16")), ("add", _p("tcp", 8500, 8500, "10.2.4.5/32"))],
     [("add", "10.2.4.5/32")]),
    # retired by a request that adds something else to the group: that does not make it narrowed
    ([], [("remove", HTTPS_VPC), ("add", SSH_WORLD)], [("remove", HTTPS_VPC), ("add", _https("10.0.7.7/32")), ("add", _https("192.168.0.9/32"))],
     [("add", "192.168.0.9/32")]),
])  # fmt: skip
def test_what_replaces_a_rule_still_there_is_not(store, held, since, asked, want):
    if held:
        _since(store, "applied", *(("add", r) for r in held))
    _since(store, "approved", *since)
    assert _propose(store, *asked)[0] == want


@pytest.mark.parametrize("how", ["approved", "applied"])
@pytest.mark.parametrize("narrowed_to", [["10.0.7.7/32"], ["10.0.7.7/32", "10.0.8.0/24"]])
def test_a_narrower_rule_taken_out_too_stays_out(store, how, narrowed_to):
    """Narrowed by one request, and the narrower rule retired by the next. Until both were applied an older plan or an
    older request brought it back: the first request still counted as a narrowing."""
    old = [("remove", HTTPS_VPC), *(("add", _https(s)) for s in narrowed_to)]
    with store:
        rid = store.propose(ACCT, REGION, "alice", "the same, asked twice", "", [("sg-1", op, r, "") for op, r in old])
    _since(store, how, *old)
    _since(store, how, ("remove", _https("10.0.7.7/32")))
    assert _propose(store, *old, ("add", SSH_WORLD))[0] == [("add", "0.0.0.0/0")]
    with store, pytest.raises(Refused, match="out of date"):
        store.decide(rid, "bob", True)
    if len(narrowed_to) == 1:  # nothing is left of the rule: a client that only another plan saw stays out as well
        assert _propose(store, old[0], ("add", _https("10.0.9.9/32")), ("add", _https("192.168.0.9/32")))[0] == [("add", "192.168.0.9/32")]


def test_a_rule_taken_out_and_wanted_again_is_replaced(store):
    """Its removal is still among the approved requests, and a later one put it back: sg_compact may merge it."""
    other, next_to_it = _https("10.7.0.0/16"), _https("10.1.0.0/16")
    _since(store, "applied", ("add", other), ("add", next_to_it))
    for changes in ([("remove", HTTPS_VPC), ("remove", other)], [("add", HTTPS_VPC)]):
        _since(store, "approved", *changes)
    got = _propose(store, ("remove", HTTPS_VPC), ("remove", next_to_it), ("add", _https("10.0.0.0/15")), ("remove", other), ("add", _https("10.7.0.7/32")))[0]
    assert got == [("add", "10.0.0.0/15"), ("remove", "10.0.0.0/16"), ("remove", "10.1.0.0/16")]


def test_a_rule_added_outside_the_tool_is_still_narrowed(store):
    """In AWS and not wanted, but nobody took it out here: a request from a read adds what replaces it, as before."""
    outside = _https("172.16.0.0/16")
    with store:
        store.observe(ACCT, REGION, {"sg-1": group({HTTPS_VPC: "", ALL_OUT: "", outside: ""}), "sg-2": group({outside: ""})}, "reconciler")
        rid = store.propose(ACCT, REGION, "alice", "another group's own", "", [("sg-2", "remove", outside, "")])
        store.decide(rid, "bob", True)
        # a merge is approved but is no list of rule changes, and a removal that was rejected took nothing out
        store.db.execute("INSERT INTO requests (at, account, region, proposer, reason, ticket, changes, status, decided_by, decided_at) VALUES "
                         "(?, ?, ?, 'alice', 'merge', '', '{\"kind\": \"merge\"}', 'approved', 'bob', ?)", (sg_db._now(), ACCT, REGION, sg_db._now()))
        store.db.execute("INSERT INTO requests (at, account, region, proposer, reason, ticket, changes, status) VALUES (?, ?, ?, 'alice', 'no', '', ?, "
                         "'rejected')", (sg_db._now(), ACCT, REGION, json.dumps([{"group": "sg-1", "op": "remove", "rule": sg_db._rule_json(outside)}])))
    got, reason = _propose(store, ("remove", outside), ("add", _https("172.16.0.7/32")))
    assert got == [("add", "172.16.0.7/32")] and reason == "from an older plan"


@pytest.mark.parametrize("since, ok", [([("remove", HTTPS_VPC)], False), ([("add", SSH_WORLD)], True),
                                       ([("remove", HTTPS_VPC), ("add", _https("10.0.7.7/32")), ("add", _https("10.0.7.8/32"))], True)])  # fmt: skip
def test_a_request_older_than_the_removal_is_not_approved(store, since, ok):
    """It was right when it was made. Approved after the rule was taken out, it let the clients back in all the same."""
    with store:
        rid = store.propose(ACCT, REGION, "alice", "narrower", "", [("sg-1", "remove", HTTPS_VPC, ""), ("sg-1", "add", _https("10.0.7.7/32"), "")])
    _since(store, "approved", *since)
    before = store.rules(ACCT, REGION, "sg-1", "desired")
    if ok:
        with store:
            store.decide(rid, "bob", True)
        assert store._request(rid)["status"] == "approved" and _https("10.0.7.7/32") in store.rules(ACCT, REGION, "sg-1", "desired")
        return
    with store, pytest.raises(Refused, match="out of date"):
        store.decide(rid, "bob", True)
    assert store._request(rid)["status"] == "pending" and store.rules(ACCT, REGION, "sg-1", "desired") == before
    with store:
        store.decide(rid, "bob", False, "out of date")
