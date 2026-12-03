"""The approval limit against moto: an approval past the limit is withdrawn before anything is sent to AWS, by
every way an approved request reaches AWS (apply from the command line, apply from the console, asset-apply) and
by a read (reconcile)."""

from __future__ import annotations

import json
import os

import pytest

import sg_db
from tests.integration.conftest import REGION

ACCOUNT = "123456789012"
NEW = ("tcp", 5432, "10.4.1.0/24")


def _db():
    return sg_db.Store(os.environ["SG_TIGHTENER_DB"])


def _ingress(ec2, gid):
    sg = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
    return {(p["IpProtocol"], p.get("FromPort"), r["CidrIp"]) for p in sg["IpPermissions"] for r in p.get("IpRanges", [])}


def _approved_days_ago(estate, days, limit="14"):
    """One approved change to the db group whose approval is ``days`` old, with the limit set (or not: "")."""
    db = estate.groups["db"]
    assert sg_db.main(["import", "--regions", REGION]) == 0
    assert sg_db.main(["add", "--region", REGION, "--group", db, "--proto", "tcp", "--port", "5432",
                       "--source", "10.4.1.0/24", "--reason", "app subnet"]) == 0  # fmt: skip
    if limit:
        assert sg_db.main(["approval-expiry", limit, "--reason", "approvals go stale"]) == 0
    store = _db()
    (req,) = store.requests("approved")
    _age(store, req["id"], days)
    return store, db, req["id"]


def _age(store, rid, days):
    store.db.execute("UPDATE requests SET decided_at = to_char(now() AT TIME ZONE 'UTC' - make_interval(days => ?), "
                     "'YYYY-MM-DD\"T\"HH24:MI:SS\"+00:00\"') WHERE id = ?", (days, rid))  # fmt: skip


def test_apply_withdraws_an_approval_past_the_limit_and_sends_nothing(estate, capsys):
    store, db, rid = _approved_days_ago(estate, 15)
    capsys.readouterr()
    assert sg_db.main(["apply", "--region", REGION, "--yes"]) == 0
    out = capsys.readouterr().out
    assert f"past the 14-day approval limit were withdrawn, not applied: #{rid}. Propose them again." in out
    assert "nothing to apply" in out and "authorize" not in out
    assert NEW not in _ingress(estate.ec2, db)
    assert store._request(rid)["status"] == "cancelled" and store.pending(ACCOUNT, REGION) == []


def test_the_console_apply_withdraws_it_before_anything_is_sent(estate):
    store, db, rid = _approved_days_ago(estate, 15)
    res = sg_db.push(store, estate.ec2, ACCOUNT, REGION, "tests")  # what the console's Apply calls
    assert res["expired"] == [rid] and res["done"] == 0
    assert NEW not in _ingress(estate.ec2, db)
    assert store._request(rid)["status"] == "cancelled"


def test_an_approval_inside_the_limit_is_applied_as_before(estate):
    store, db, rid = _approved_days_ago(estate, 13)
    res = sg_db.push(store, estate.ec2, ACCOUNT, REGION, "tests")
    assert "expired" not in res and res["done"] == 1 and res["settled"] == [rid]
    assert NEW in _ingress(estate.ec2, db)


def test_with_no_limit_an_old_approval_is_applied_as_before(estate, capsys):
    store, db, rid = _approved_days_ago(estate, 400, limit="")
    capsys.readouterr()
    assert sg_db.main(["apply", "--region", REGION, "--yes"]) == 0
    out = capsys.readouterr().out
    assert "limit" not in out and f"request(s) applied: #{rid}" in out
    assert NEW in _ingress(estate.ec2, db)
    assert "expired" not in sg_db.push(store, estate.ec2, ACCOUNT, REGION, "tests")


def test_a_read_withdraws_it(estate):
    store, db, rid = _approved_days_ago(estate, 15)
    assert store.pending(ACCOUNT, REGION) != []
    assert sg_db.main(["reconcile", "--regions", REGION, "--no-cloudtrail"]) == 0  # 0: nothing is left waiting
    assert store._request(rid)["status"] == "cancelled" and store.pending(ACCOUNT, REGION) == []
    assert NEW not in _ingress(estate.ec2, db)


def test_an_asset_request_past_the_limit_is_refused_and_nothing_is_created(estate):
    eni = estate.enis["10.4.2.10"]
    flows = [{"src": "10.20.33.11", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": eni}]
    with open("approved.json", "w", encoding="utf-8") as fh:
        json.dump({"schema": "sg-tightener.approved/v2", "ips": ["10.20.33.11"], "flows": flows}, fh)
    assert sg_db.main(["import", "--regions", REGION]) == 0
    assert sg_db.main(["asset-plan", "--region", REGION, "--eni", eni, "--approved", "approved.json",
                       "--out", "asset-plan.json"]) == 0  # fmt: skip
    assert sg_db.main(["asset-propose", "--plan", "asset-plan.json", "--reason", "isolate api-a"]) == 0
    assert sg_db.main(["approval-expiry", "14", "--reason", "approvals go stale"]) == 0
    store = _db()
    (req,) = store.requests("approved")
    _age(store, req["id"], 15)
    groups = len(estate.ec2.describe_security_groups()["SecurityGroups"])
    with pytest.raises(SystemExit, match=f"request #{req['id']} is cancelled: .*Expired: not applied within 14 day"):
        sg_db.main(["asset-apply", str(req["id"]), "--yes"])
    assert len(estate.ec2.describe_security_groups()["SecurityGroups"]) == groups
    assert [g["GroupId"] for g in estate.ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Groups"]] == [estate.groups["api"]]
