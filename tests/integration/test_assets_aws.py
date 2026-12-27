"""Surveillance and enforce modes, the DryRun permission check, and one asset tightened on its own: a group of
its own from its own flows, two-person approval, the swap, the asset's audit trail, an outside change found by
reconcile, and the revert. Auto scaling instances are refused."""

from __future__ import annotations

import json
import os
import runpy
import sys

import boto3
import pytest
from moto.core import DEFAULT_ACCOUNT_ID as ACCOUNT_ID
from moto.ec2.models import ec2_backends

import sg_assets
import sg_db
from tests.integration.conftest import REGION


def _db():
    return sg_db.Store(os.environ["SG_TIGHTENER_DB"])


def _eni_groups(ec2, eni):
    return sorted(g["GroupId"] for g in ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Groups"])


def _ingress(ec2, gid):
    sg = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
    return {(p["IpProtocol"], p.get("FromPort"), r["CidrIp"]) for p in sg["IpPermissions"] for r in p.get("IpRanges", [])}


class _Who:
    def __init__(self, monkeypatch):
        self.arn = "arn:aws:sts::123456789012:assumed-role/Ops/alice@example.com"
        monkeypatch.setattr(sg_db, "account_of", lambda session=None: ("123456789012", self.arn))
        monkeypatch.setattr(sg_db.sg_tightener, "caller_arn", lambda: self.arn)

    def be(self, name):
        self.arn = f"arn:aws:sts::123456789012:assumed-role/Ops/{name}@example.com"


def _approved(estate, path="approved.json"):
    api_a = estate.enis["10.4.2.10"]
    flows = [{"src": "10.20.33.11", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": api_a},
             {"src": "10.20.33.12", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": api_a},
             {"src": "10.4.9.50", "dst": "10.4.2.11", "dstport": 9100, "protocol": "6", "interface": estate.enis["10.4.2.11"]}]
    doc = {"schema": "sg-tightener.approved/v2", "ips": sorted({f["src"] for f in flows}), "flows": flows}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return path


def test_a_refusal_from_the_command_line_is_a_sentence_not_a_traceback(estate, monkeypatch):
    """Run as a script, sg_db is loaded a second time by sg_assets, and `except Refused` did not know the other one's."""
    path = _approved(estate)
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({**doc, "flow_log_check": {"cut_hours": 2.0}}, fh)
    monkeypatch.setattr(sys, "argv", ["sg_db.py", "asset-plan", "--region", REGION, "--eni", estate.enis["10.4.2.10"], "--approved", path])
    with pytest.raises(SystemExit, match="approved.json is missing sources"):
        runpy.run_path(sg_db.__file__, run_name="__main__")


def test_surveillance_is_the_default_and_refuses_every_write(estate, capsys):
    ec2, db = estate.ec2, estate.groups["db"]
    store = _db()
    with store:
        store.set_mode("*", "surveillance", "test", "report only")
    assert sg_db.main(["import", "--regions", REGION]) == 0
    assert sg_db.main(["add", "--region", REGION, "--group", db, "--proto", "tcp", "--port", "5432",
                       "--source", "10.4.1.0/24", "--reason", "app subnet"]) == 0  # proposing is reporting
    with pytest.raises(SystemExit, match="surveillance mode"):
        sg_db.main(["apply", "--region", REGION, "--yes"])
    assert ("tcp", 5432, "10.4.1.0/24") not in _ingress(ec2, db)
    with pytest.raises(SystemExit, match="surveillance mode"):
        sg_db.main(["create-group", "--region", REGION, "--vpc", estate.vpc_id, "--name", "x", "--description", "x",
                    "--reason", "x"])
    with pytest.raises(SystemExit, match="surveillance mode"):
        sg_db.track(ec2, REGION, "sg_tightener apply")
    sg_db.track(ec2, REGION, "sg_tightener revert", strict=False)  # an undo is always allowed

    account = store.regions()[0][0]
    with pytest.raises(SystemExit, match="check the permissions first"):
        sg_db.main(["mode", "enforce", "--account", account, "--reason", "ready"])
    assert sg_db.main(["check", "--regions", REGION, "--assets"]) == 0
    assert "can change all 4 group(s) checked and swap an asset's groups" in capsys.readouterr().out
    assert store.permissions(account)[0]["ok"]
    assert sg_db.main(["mode", "enforce", "--account", account, "--reason", "ready"]) == 0
    assert store.mode(account) == "enforce" and store.mode("999999999999") == "surveillance"
    assert sg_db.main(["apply", "--region", REGION, "--yes"]) == 0
    assert ("tcp", 5432, "10.4.1.0/24") in _ingress(ec2, db)
    actions = [e["action"] for e in store.log()]
    assert "permissions-checked" in actions and "mode-enforce" in actions


def test_apply_changes_nothing_when_the_dry_run_is_denied(estate, monkeypatch):
    ec2, db = estate.ec2, estate.groups["db"]
    sg_db.main(["import", "--regions", REGION])
    sg_db.main(["add", "--region", REGION, "--group", db, "--proto", "tcp", "--port", "5432",
                "--source", "10.4.1.0/24", "--reason", "app subnet"])
    real = sg_db._dry

    def deny_revoke(call, **kw):
        if call.__name__ == "revoke_security_group_ingress":
            return "denied"
        return real(call, **kw)

    monkeypatch.setattr(sg_db, "_dry", deny_revoke)
    with pytest.raises(SystemExit, match="(?s)cannot make every change.*not allowed revoke_security_group_ingress"):
        sg_db.main(["apply", "--region", REGION, "--yes"])
    assert ("tcp", 5432, "10.4.1.0/24") not in _ingress(ec2, db)
    assert not _db().permissions()[0]["ok"]


def test_one_asset_gets_a_group_of_its_own_with_approval_audit_and_revert(estate, monkeypatch, capsys):
    ec2, api = estate.ec2, estate.groups["api"]
    eni = estate.enis["10.4.2.10"]
    who = _Who(monkeypatch)
    assert sg_db.main(["import", "--regions", REGION]) == 0
    store = _db()
    with store:
        store.set_approvals(True, "test", "two people")
    assert [a["groups"] for a in sg_assets.list_assets(store, "123456789012", REGION) if a["eni"] == eni] == [[api]]

    assert sg_db.main(["asset-plan", "--region", REGION, "--eni", eni, "--approved", _approved(estate),
                       "--out", "asset-plan.json"]) == 0
    with open("asset-plan.json", encoding="utf-8") as fh:
        plan = json.load(fh)
    srcs = {r["source"] for r in plan["ingress"]}
    assert "10.0.0.0/8" not in srcs and "172.16.0.0/12" not in srcs, "the wide private ranges are narrowed"
    assert any(r["from"] == 443 and r["source"].startswith("10.20.33.") for r in plan["ingress"])
    assert not any(r["from"] == 9100 for r in plan["ingress"]), "9100 only ever reached the other interface"
    assert plan["integrity"]["sha256"]
    assert _eni_groups(ec2, eni) == [api], "planning changes nothing"

    assert sg_db.main(["asset-propose", "--plan", "asset-plan.json", "--reason", "isolate api-a", "--ticket", "CHG-5"]) == 0
    (req,) = store.requests("pending")
    assert req["kind"] == "asset"
    with pytest.raises(SystemExit, match="different person"):
        sg_db.main(["approve", str(req["id"])])
    who.be("bob")
    assert sg_db.main(["approve", str(req["id"]), "--note", "flows checked"]) == 0
    assert "asset-apply" in capsys.readouterr().out
    assert sg_db.main(["asset-apply", str(req["id"]), "--yes"]) == 0
    (new,) = _eni_groups(ec2, eni)
    assert new != api and _eni_groups(ec2, estate.enis["10.4.2.11"]) == [api], "the other interface is untouched"
    assert ("tcp", 443, "10.0.0.0/8") not in _ingress(ec2, new)
    assert new in store.groups("123456789012", REGION), "the new group is in the database"
    assert store._request(req["id"])["status"] == "applied"

    # someone puts it back on the shared group by hand: reconcile records it against the asset
    ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[api])
    assert sg_db.main(["reconcile", "--regions", REGION, "--no-cloudtrail"]) == 1
    assert f"asset {eni}" in capsys.readouterr().out
    ec2.modify_network_interface_attribute(NetworkInterfaceId=eni, Groups=[new])
    sg_db.main(["reconcile", "--regions", REGION, "--no-cloudtrail"])

    assert sg_db.main(["asset-revert", "--region", REGION, "--eni", eni, "--reason", "rollback test"]) == 0
    assert _eni_groups(ec2, eni) == [api]
    capsys.readouterr()
    assert sg_db.main(["asset-log", "--eni", eni]) == 0
    log = capsys.readouterr().out
    for action in ("assets-imported", "asset-request-proposed", "request-approved", "asset-swapped",
                   "asset-groups-changed", "asset-reverted"):
        assert action in log, action
    assert store.verify()[0]


def test_an_asset_keeps_sources_whose_flows_a_deleted_interface_logged(estate, caplog):
    """The asset's address was another interface's earlier in the window. Whether the asset or the earlier holder
    got that traffic is unknown, so the source is kept. Another live interface's record of the address is not."""
    eni, other = estate.enis["10.4.2.10"], estate.enis["10.4.2.11"]
    flows = [{"src": "10.20.33.11", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": eni},
             {"src": "10.20.33.77", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": "eni-0deleted"},
             {"src": "10.20.33.88", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": other},
             {"src": "10.20.33.99", "dst": "10.4.2.11", "dstport": 443, "protocol": "6", "interface": "eni-0deleted"}]
    approved = {"ips": sorted({f["src"] for f in flows}), "flows": flows, "unread_objects": ["p/bad.log.gz"]}
    with caplog.at_level("WARNING"):
        (plan,) = sg_assets.plan_asset(estate.ec2, "123456789012", REGION, approved, eni=eni)
    assert plan["unread_objects"] == ["p/bad.log.gz"], "analyse went on without an object: the asset plan says so too"
    assert "approved.json was built without 1 S3 flow-log object(s)" in caplog.text
    assert any("NOTE: built without 1 S3 flow-log object(s)" in line for line in sg_assets.plan_text(plan))
    assert {r["source"] for r in plan["ingress"] if r["from"] == 443} == {"10.20.33.11/32", "10.20.33.77/32"}
    assert plan["evidence"]["flows"] == 2 and plan["logged_by_missing_interface"] == ["10.4.2.10"]
    said = "flows to 10.4.2.10 were logged by an interface that is"
    assert f"{eni}: {said} not in {REGION} now" in caplog.text
    assert any(f"NOTE: {said} gone" in line for line in sg_assets.plan_text(plan))

    caplog.clear()
    with caplog.at_level("WARNING"):
        (plain,) = sg_assets.plan_asset(estate.ec2, "123456789012", REGION, {"ips": approved["ips"], "flows": flows[:1]}, eni=eni)
    assert plain["logged_by_missing_interface"] == [] and "logged by an interface" not in caplog.text
    assert plain["unread_objects"] == [] and "built without" not in caplog.text
    assert not any("NOTE" in line for line in sg_assets.plan_text(plain))


def test_whoever_approves_an_asset_request_sees_which_flows_a_deleted_interface_logged(estate, monkeypatch, capsys, caplog):
    """Regression: the request kept a fixed list of the plan's keys, so the note stopped at whoever planned it."""
    _Who(monkeypatch)
    assert sg_db.main(["import", "--regions", REGION]) == 0
    path, eni = _approved(estate), estate.enis["10.4.2.10"]
    with open(path, encoding="utf-8") as fh:
        approved = json.load(fh)
    approved["flows"].append({"src": "10.20.33.77", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": "eni-0deleted"})
    approved["ips"].append("10.20.33.77")
    approved["unread_objects"] = ["p/bad.log.gz"]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(approved, fh)
    assert sg_db.main(["asset-plan", "--region", REGION, "--eni", eni, "--approved", path, "--out", "asset-plan.json"]) == 0
    note = "NOTE: flows to 10.4.2.10 were logged by an interface that is gone"
    assert note in capsys.readouterr().out
    caplog.clear()
    with caplog.at_level("WARNING"):
        assert sg_db.main(["asset-propose", "--plan", "asset-plan.json", "--reason", "isolate api-a"]) == 0
    assert "this asset plan was built without 1 S3 flow-log object(s)" in caplog.text
    (req,) = _db().requests("approved")  # approvals are off here: one person's request is approved as made
    assert req["changes"]["logged_by_missing_interface"] == ["10.4.2.10"]
    assert req["changes"]["unread_objects"] == ["p/bad.log.gz"]
    capsys.readouterr()
    assert sg_db.main(["requests"]) == 0
    out = capsys.readouterr().out
    assert note in out and "NOTE: built without 1 S3 flow-log object(s) that could not be read" in out

    other = estate.enis["10.4.2.11"]
    assert sg_db.main(["asset-plan", "--region", REGION, "--eni", other, "--approved", path, "--out", "other.json"]) == 0
    with open("other.json", encoding="utf-8") as fh:
        plan = json.load(fh)
    older = {k: v for k, v in plan.items()
             if k not in ("logged_by_missing_interface", "unread_objects", "integrity")}  # as it was written before
    with open("older.json", "w", encoding="utf-8") as fh:
        json.dump(sg_db.sg_tightener.sign(older, plan["integrity"]["by"]), fh)
    assert sg_db.main(["asset-propose", "--plan", "older.json", "--reason", "isolate api-a"]) == 0
    (old,) = [r for r in _db().requests("approved") if r["changes"]["eni"] == other]
    assert old["changes"]["logged_by_missing_interface"] == [] and old["changes"]["unread_objects"] == []


def test_an_asset_attached_to_nothing_keeps_the_rules_it_has(estate):
    """No traffic can reach it, so the plan of its own group must not empty it of rules."""
    eni = estate.enis["10.4.2.10"]
    ec2_backends[ACCOUNT_ID][REGION].get_network_interface(eni).status = "available"
    approved = {"flows": [], "ips": [], "flow_log_check": {"resources": [estate.vpc_id]}}
    plan = sg_assets.plan_asset(estate.ec2, ACCOUNT_ID, REGION, approved, eni=eni)[0]
    assert plan["narrowed"] == {"removed": [], "added": []}
    assert len(plan["ingress"]) == 3


@pytest.mark.parametrize("logged, removed", [([], 0), (None, 3)], ids=["no-record-at-all", "not-said"])
def test_an_asset_that_logged_nothing_keeps_the_rules_it_has(estate, logged, removed):
    """A stopped instance: its interface is in-use, but wrote no flow-log record."""
    approved = {"flows": [], "ips": [], "flow_log_check": {"resources": [estate.vpc_id]}}
    if logged is not None:
        approved["interfaces_logged"] = logged
    plan = sg_assets.plan_asset(estate.ec2, ACCOUNT_ID, REGION, approved, eni=estate.enis["10.4.2.10"])[0]
    assert len(plan["narrowed"]["removed"]) == removed and len(plan["ingress"]) == 3 - removed


@pytest.mark.parametrize("lost, removed, note", [
    (0.3, 0, "in 30% of the window: its inbound rules are kept"), (0.01, 0, "in 1% of the window: its inbound rules are kept"),
    (0.00996, 3, "in 0.996% of the window: a rule used only then looks unused"), (0.000008, 3, "in 0.0008% of the window: a rule used only then looks unused"),
    (None, 3, "")], ids=["much", "just", "just-not", "little", "none"])  # fmt: skip
def test_an_asset_whose_records_aws_lost_keeps_the_rules_it_has(estate, monkeypatch, capsys, lost, removed, note):
    """And whoever approves the plan can read it: in the plan, its text and the reason of the request."""
    _Who(monkeypatch)
    assert sg_db.main(["import", "--regions", REGION]) == 0
    eni = estate.enis["10.4.2.10"]
    approved = {"flows": [], "ips": [], "flow_log_check": {"resources": [estate.vpc_id]}, "records_lost": {eni: lost, "eni-0other": 0.9}}
    plan = sg_assets.plan_asset(estate.ec2, ACCOUNT_ID, REGION, approved, eni=eni)[0]
    assert len(plan["narrowed"]["removed"]) == removed and len(plan["ingress"]) == 3 - removed
    assert plan.get("records_lost") == lost and [x for x in sg_assets.plan_text(plan) if "SKIPDATA" in x] == [
        f"  NOTE: AWS lost flow-log records (SKIPDATA) of it {note}"] * bool(note)  # fmt: skip
    with _db() as store:
        rid = sg_assets.propose(store, plan, "ann", "isolate it")
    req = _db()._request(rid)
    assert req["reason"] == "isolate it" + (f" [AWS lost flow-log records of it {note.split(':')[0]}]" if lost else "")
    assert ("SKIPDATA" in "\n".join(sg_assets.plan_text(req["changes"]))) == bool(lost), "asset-apply prints this before it asks"


def test_an_asset_keeps_flows_to_a_prefix_delegated_to_it(estate):
    """Pods get addresses from a prefix delegated to the node's interface. A flow to one of them with no interface
    id, or logged by an interface that is gone, is the asset's, as build_plan already reads it."""
    eni = estate.enis["10.4.2.10"]

    class WithPrefix:  # moto does not model delegated prefixes: EC2 answers as it would with one on the interface
        def __getattr__(self, name):
            return getattr(estate.ec2, name)

        def describe_network_interfaces(self, **kw):
            out = estate.ec2.describe_network_interfaces(**kw)
            for e in out["NetworkInterfaces"]:
                if e["NetworkInterfaceId"] == eni:
                    e["Ipv4Prefixes"] = [{"Ipv4Prefix": "10.4.3.0/28"}]
            return out

    flows = [{"src": "10.20.33.11", "dst": "10.4.3.5", "dstport": 443, "protocol": "6"},
             {"src": "10.20.33.77", "dst": "10.4.3.6", "dstport": 443, "protocol": "6", "interface": "eni-0deleted"},
             {"src": "10.20.33.88", "dst": "10.4.3.99", "dstport": 443, "protocol": "6"}]  # outside the prefix
    approved = {"ips": sorted({f["src"] for f in flows}), "flows": flows}
    (plan,) = sg_assets.plan_asset(WithPrefix(), "123456789012", REGION, approved, eni=eni)
    assert {r["source"] for r in plan["ingress"] if r["from"] == 443} == {"10.20.33.11/32", "10.20.33.77/32"}
    assert plan["evidence"]["flows"] == 2 and plan["logged_by_missing_interface"] == ["10.4.3.6"]


def test_an_auto_scaling_instance_is_refused_and_pointed_at_its_groups(estate):
    ec2 = estate.ec2
    sub = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    inst = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, SubnetId=sub,
                             SecurityGroupIds=[estate.groups["api"]],
                             TagSpecifications=[{"ResourceType": "instance",
                                                 "Tags": [{"Key": "aws:autoscaling:groupName", "Value": "web-asg"}]}])["Instances"][0]
    with pytest.raises(sg_db.Refused, match="auto scaling group web-asg.*launch template"):
        sg_assets.plan_asset(ec2, "123456789012", REGION, {"flows": [], "ips": []}, instance=inst["InstanceId"])
    assets = {a["instance"]: a for a in sg_assets.describe_assets(boto3.client("ec2", region_name=REGION))}
    assert assets[inst["InstanceId"]]["asg"] == "web-asg"
