"""What the database wants after a change made while other changes wait (sg_extend, revert), and what apply
sends to AWS when an add fails, against moto."""

from __future__ import annotations

import os

import boto3
import pytest

import sg_db
from tests.integration.conftest import REGION

WORLD = "0.0.0.0/0"


def _perm(port, cidr):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}


def _sources(ec2, gid, port):
    sg = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
    return sorted(r["CidrIp"] for p in sg["IpPermissions"] if p.get("FromPort") == port for r in p.get("IpRanges", []))


def _from_api(ec2, port, account):
    """A rule from the api group, spelt with the account as a manifest spells it."""
    api = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["api"]}])["SecurityGroups"][0]["GroupId"]
    return ({"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "UserIdGroupPairs": [{"GroupId": api, "UserId": account}]},
            ("in", "tcp", port, port, api))


def _pending(store, account):
    return sorted((op, r[2], r[4]) for _, op, r, _ in store.pending(account, REGION))


class _Faulty:
    """The EC2 client, with one describe that fails when asked to and adds that fail for chosen sources."""

    def __init__(self, ec2, refuse=()):
        self._ec2, self._refuse, self.fail_describe, self.sent = ec2, set(refuse), False, []

    def describe_security_groups(self, **kw):
        if self.fail_describe and not kw.get("DryRun"):
            self.fail_describe = False
            raise RuntimeError("RequestLimitExceeded")
        return self._ec2.describe_security_groups(**kw)

    def authorize_security_group_ingress(self, **kw):
        cidrs = [r["CidrIp"] for p in kw["IpPermissions"] for r in p.get("IpRanges", [])]
        if not kw.get("DryRun"):
            self.sent += cidrs
            if self._refuse & set(cidrs):
                raise RuntimeError("RulesPerSecurityGroupLimitExceeded")
        return self._ec2.authorize_security_group_ingress(**kw)

    def __getattr__(self, name):
        return getattr(self._ec2, name)


@pytest.fixture
def waiting(estate):
    """The db group with a change approved and not applied, and a rule someone added in the console."""
    ec2, db = estate.ec2, estate.groups["db"]
    assert sg_db.main(["import", "--regions", REGION]) == 0
    assert sg_db.main(["add", "--region", REGION, "--group", db, "--proto", "tcp", "--port", "5432",
                       "--source", "10.4.1.0/24", "--reason", "app subnet"]) == 0
    ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(22, WORLD)])
    store = sg_db.Store(os.environ["SG_TIGHTENER_DB"])
    yield ec2, db, store, boto3.client("sts").get_caller_identity()["Account"]
    store.close()


def test_break_glass_changes_desired_by_its_own_rule_only(waiting):
    ec2, db, store, account = waiting
    t = sg_db.track(ec2, REGION, "sg_extend", reason="break-glass", strict=False)
    t.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(8443, "10.9.0.0/16")])
    assert ("in", "tcp", 8443, 8443, "10.9.0.0/16") in store.rules(account, REGION, db, "desired")
    # the console rule is still an outside change to put back or adopt, and the approved change is still to apply
    assert _pending(store, account) == [("add", 5432, "10.4.1.0/24"), ("remove", 22, WORLD)]
    assert [r["status"] for r in store.requests()] == ["approved"]
    assert "adopted" not in {e["action"] for e in store.log(limit=1000)}
    assert set(store.groups(account, REGION)) == set(sg_db.read_live(ec2, account)), "the other groups are untouched"


def test_a_strict_tool_makes_one_read_for_each_write(estate):
    """sg_tightener apply and sg_compact apply start with nothing waiting: they are not given the second read."""
    calls = []
    faulty = _Faulty(estate.ec2)
    faulty.describe_security_groups = lambda **kw: calls.append(kw) or estate.ec2.describe_security_groups(**kw)
    t = sg_db.track(faulty, REGION, "sg_tightener apply", reason="plan")
    del calls[:]
    t.authorize_security_group_ingress(GroupId=estate.groups["db"], IpPermissions=[_perm(8443, "10.9.0.0/16")])
    assert len(calls) == 1


def test_a_rule_added_outside_during_the_run_is_not_taken_as_the_tools(waiting, caplog):
    ec2, db, store, account = waiting
    t = sg_db.track(ec2, REGION, "sg_extend", reason="break-glass", strict=False)
    ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(3389, WORLD)])  # after the tool's first read
    with caplog.at_level("WARNING"):
        t.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(8443, "10.9.0.0/16")])
    assert f"{db} was changed outside sg-tightener" in caplog.text
    assert ("remove", 3389, WORLD) in _pending(store, account)
    by = {(e["origin"], e["action"]): e["detail"] for e in store.log(limit=1000)}
    assert [r["source"] for r in by[("sg_extend", "authorize-security-group-ingress")]["added"]] == ["10.9.0.0/16"]
    assert [(r["from"], r["source"]) for r in by[("external", "rules-changed")]["added"]] == [(3389, WORLD)]


def test_a_read_that_fails_does_not_hold_back_break_glass(waiting, caplog):
    ec2, db, store, account = waiting
    faulty = _Faulty(ec2)
    t = sg_db.track(faulty, REGION, "sg_extend", reason="break-glass", strict=False)
    ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(3389, WORLD)])  # after the tool's first read
    faulty.fail_describe = True
    pair, from_api = _from_api(ec2, 8443, account)
    with caplog.at_level("WARNING"):
        t.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(8443, "10.9.0.0/16"), pair])
    assert "could not check for outside changes" in caplog.text
    assert _sources(ec2, db, 8443) == ["10.9.0.0/16"]
    want = store.rules(account, REGION, db, "desired")
    assert ("in", "tcp", 8443, 8443, "10.9.0.0/16") in want and from_api in want
    # the rule added outside meanwhile is not wanted and not put down as the tool's: the next read records it
    assert _pending(store, account) == [("add", 5432, "10.4.1.0/24"), ("remove", 22, WORLD)]
    assert [r["from"] for r in store.log()[-1]["detail"]["added"]] == [8443, 8443]
    (found,) = sg_db.ensure_current(store, ec2, account, REGION, "tests")
    assert [(r["from"], r["source"]) for r in found["added"]] == [(3389, WORLD)]
    assert _pending(store, account) == [("add", 5432, "10.4.1.0/24"), ("remove", 22, WORLD), ("remove", 3389, WORLD)]
    faulty.fail_describe = True  # an outbound rule is told from an outside change the same way
    t.authorize_security_group_egress(GroupId=db, IpPermissions=[_perm(8443, "10.9.0.0/16")])
    assert ("out", "tcp", 8443, 8443, "10.9.0.0/16") in store.rules(account, REGION, db, "desired")


def test_break_glass_that_makes_an_approved_change_marks_it_applied(waiting, caplog):
    ec2, db, store, _account = waiting
    t = sg_db.track(ec2, REGION, "sg_extend", reason="break-glass", strict=False)
    with caplog.at_level("INFO"):
        t.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(5432, "10.4.1.0/24")])
    (req,) = store.requests()
    assert req["status"] == "applied" and f"request(s) #{req['id']} are now fully in AWS" in caplog.text


def test_aws_is_not_asked_inside_the_database_transaction(waiting):
    """The transaction's lock is one for the whole database: a slow describe inside it would hold up every writer."""
    ec2, db, _store, _account = waiting
    faulty, held = _Faulty(ec2), []
    t = sg_db.track(faulty, REGION, "sg_extend", reason="break-glass", strict=False)
    faulty.describe_security_groups = lambda **kw: held.append(t._store.db.held) or ec2.describe_security_groups(**kw)
    t.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(8443, "10.9.0.0/16")])
    t.record(db, restored=[], taken=[])
    assert held == [False, False, False]


def test_revert_records_only_the_rules_it_was_for_and_only_as_aws_holds_them(waiting, caplog):
    """What revert hands to record: the rules it restored and those it took away, whether or not it made a call."""
    ec2, db, store, account = waiting
    t = sg_db.track(ec2, REGION, "sg_tightener revert", strict=False)
    (back, back_rule), (gone, gone_rule) = _from_api(ec2, 9001, account), _from_api(ec2, 9002, account)
    t.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(9000, "10.9.0.0/16"), gone])  # wanted and held
    ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[_perm(8443, "10.9.0.0/16"), back])  # restored, record lost
    ec2.revoke_security_group_ingress(GroupId=db, IpPermissions=[_perm(9000, "10.9.0.0/16"), gone])  # taken away, record lost
    with caplog.at_level("WARNING"):
        t.record(db, restored=[_perm(8443, "10.9.0.0/16"), back, _perm(8444, "10.9.0.0/16")],  # 8444 could not be restored
                 taken=[_perm(9000, "10.9.0.0/16"), gone, _perm(5432, "10.0.0.0/8")])  # 5432 could not be taken away: still wanted
    assert f"{db} was changed outside sg-tightener" in caplog.text
    want = store.rules(account, REGION, db, "desired")
    assert back_rule in want and gone_rule not in want
    assert _pending(store, account) == [("add", 5432, "10.4.1.0/24"), ("remove", 22, WORLD)]
    assert store.rules(account, REGION, db, "synced") == sg_db.read_live(ec2, account, [db])[db]["rules"]
    assert [(e["origin"], e["action"]) for e in store.log(limit=1000)][-2:] == [
        ("external", "rules-changed"), ("sg_tightener revert", "desired-changed")]


def test_recording_a_group_deleted_meanwhile_drops_it(waiting):
    ec2, db, store, account = waiting
    t = sg_db.track(ec2, REGION, "sg_tightener revert", reason="revert", strict=False)
    for eni in ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [db]}])["NetworkInterfaces"]:
        ec2.delete_network_interface(NetworkInterfaceId=eni["NetworkInterfaceId"])
    ec2.delete_security_group(GroupId=db)
    t.record(db, restored=[_perm(5432, "10.0.0.0/8")], taken=[])
    assert db not in store.groups(account, REGION)


def test_a_failed_add_under_bridge_leaves_nothing_wider_than_before(estate):
    """api lets 443 in from 10.0.0.0/8 and 172.16.0.0/12. Bridge used to add 0.0.0.0/0 first, and an add that
    then failed left it there with both old rules gone."""
    ec2, api = estate.ec2, estate.groups["api"]
    assert sg_db.main(["import", "--regions", REGION]) == 0
    old = [("in", "tcp", 443, 443, "10.0.0.0/8"), ("in", "tcp", 443, 443, "172.16.0.0/12")]
    store = sg_db.Store(os.environ["SG_TIGHTENER_DB"])
    try:
        account = boto3.client("sts").get_caller_identity()["Account"]
        with store:
            store.desire(account, REGION, api, "tests", "narrow", remove=old,
                         add={("in", "tcp", 443, 443, "10.4.2.0/24"): "", ("in", "tcp", 443, 443, "172.16.5.0/24"): ""})
        faulty = _Faulty(ec2, refuse={"172.16.5.0/24"})
        out = sg_db.push(store, faulty, account, REGION, "tests", strategy="bridge")
    finally:
        store.close()
    assert sorted(faulty.sent) == ["10.4.2.0/24", "172.16.5.0/24"]  # only rules that are wanted were ever sent
    assert _sources(ec2, api, 443) == ["10.0.0.0/8", "10.4.2.0/24", "172.16.0.0/12"]  # the old rules are still in
    assert out["done"] == 1 and len(out["failed"]) == 3
