"""Two operations on one region at once, against moto: a read (reconcile) around an apply, and two applies of one
asset request. Each test holds one side still at the moment that matters (an Event inside its AWS call) and lets
the other run, so the order is the same every time: no timing loop decides it."""

from __future__ import annotations

import json
import os
import threading
import time

import boto3
import psycopg
import pytest

import sg_assets
import sg_db
import sg_remediate
from tests.integration.conftest import REGION

ACCOUNT = "123456789012"
NEW = ("tcp", 5432, "10.4.1.0/24")


def _db():
    return sg_db.Store(os.environ["SG_TIGHTENER_DB"])


def _ingress(ec2, gid):
    sg = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
    return {(p["IpProtocol"], p.get("FromPort"), r["CidrIp"]) for p in sg["IpPermissions"] for r in p.get("IpRanges", [])}


class _Run(threading.Thread):
    """A call on its own thread and its own database connection; what it returned or raised is kept."""

    def __init__(self, fn):
        super().__init__(daemon=True)
        self.fn, self.result, self.error = fn, None, None
        self.start()

    def run(self):
        store = _db()
        try:
            self.result = self.fn(store)
        except BaseException as exc:  # noqa: BLE001 - the test asserts on it
            self.error = exc
        finally:
            store.close()


def _settled(run: _Run) -> str:
    """Wait until the call has finished, or is waiting for a lock another session holds: "done" or "waiting"."""
    deadline = time.monotonic() + 30
    with psycopg.connect(sg_db.sg_store.dsn(), autocommit=True) as con:
        while time.monotonic() < deadline:
            if not run.is_alive():
                return "done"
            if con.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = "
                           "(SELECT oid FROM pg_database WHERE datname = current_database())").fetchone()[0]:
                return "waiting"
            time.sleep(0.02)
    raise AssertionError("the call neither finished nor waited for a lock")


class _Held:
    """An EC2 client that stops inside one call until the test lets it go."""

    def __init__(self, ec2):
        self._ec2, self.reached, self.go = ec2, threading.Event(), threading.Event()

    def __getattr__(self, name):
        return getattr(self._ec2, name)

    def hold(self):
        self.reached.set()
        assert self.go.wait(60), "the test never let the held call go"


def _external(store):
    return [(e["action"], e["detail"]) for e in store.log() if e["origin"] == "external"]


def _wanted(estate):
    """The region imported, and one approved change waiting to be applied (approvals are off in these tests)."""
    db = estate.groups["db"]
    assert sg_db.main(["import", "--regions", REGION]) == 0
    assert sg_db.main(["add", "--region", REGION, "--group", db, "--proto", "tcp", "--port", "5432",
                       "--source", "10.4.1.0/24", "--reason", "app subnet"]) == 0  # fmt: skip
    return db


def test_a_read_taken_before_an_apply_is_not_written_after_it(estate):
    """A reconcile reads AWS, an apply then changes AWS and records it, and only then would the reconcile write
    what it read: the apply's own change would go into the audit trail as made outside the tool."""
    db = _wanted(estate)

    class ReadThenHeld(_Held):
        def get_paginator(self, name):
            pager, held = self._ec2.get_paginator(name), self

            class Pages:
                def paginate(self, **kw):
                    pages = list(pager.paginate(**kw))
                    if name == "describe_security_groups":
                        held.hold()  # AWS has answered; the answer is not yet in the database
                    return pages

            return Pages()

    slow = ReadThenHeld(estate.ec2)
    read = _Run(lambda st: sg_db.ensure_current(st, slow, ACCOUNT, REGION, "reader"))
    assert slow.reached.wait(30)
    apply = _Run(lambda st: sg_db.push(st, estate.ec2, ACCOUNT, REGION, "applier"))
    _settled(apply)
    slow.go.set()
    read.join(30)
    apply.join(30)
    assert read.error is None and apply.error is None, (read.error, apply.error)
    assert NEW in _ingress(estate.ec2, db)
    store = _db()
    assert _external(store) == [], "the apply's own change was recorded as made outside the tool"
    assert (sg_db.IN, "tcp", 5432, 5432, "10.4.1.0/24") in store.rules(ACCOUNT, REGION, db, "synced")
    assert store.pending(ACCOUNT, REGION) == []
    store.close()


def test_a_read_during_an_apply_waits_for_the_apply_to_record_its_change(estate):
    """The apply has changed AWS and has not yet recorded it; a reconcile reading AWS then would find the new rule
    missing from synced and call it an outside change."""
    db = _wanted(estate)

    class ChangedThenHeld(_Held):
        def authorize_security_group_ingress(self, **kw):
            res = self._ec2.authorize_security_group_ingress(**kw)
            if not kw.get("DryRun"):
                self.hold()  # AWS holds the rule; the database does not say so yet
            return res

    slow = ChangedThenHeld(estate.ec2)
    apply = _Run(lambda st: sg_db.push(st, slow, ACCOUNT, REGION, "applier"))
    assert slow.reached.wait(30)
    read = _Run(lambda st: sg_db.ensure_current(st, estate.ec2, ACCOUNT, REGION, "reader"))
    _settled(read)
    slow.go.set()
    apply.join(30)
    read.join(30)
    assert read.error is None and apply.error is None, (read.error, apply.error)
    store = _db()
    assert _external(store) == [], "the apply's own change was recorded as made outside the tool"
    assert (sg_db.IN, "tcp", 5432, 5432, "10.4.1.0/24") in store.rules(ACCOUNT, REGION, db, "synced")
    store.close()


def test_a_second_apply_of_one_asset_request_is_refused(estate):
    """Two applies of the same approved asset request at once: both would pass the "is it approved" check, and
    both would create a group. Real AWS refuses the second group only when both land in the same minute (the name
    carries the minute); the fake below gives each create its own name, as two different minutes would."""
    eni = estate.enis["10.4.2.10"]
    flows = [{"src": "10.20.33.11", "dst": "10.4.2.10", "dstport": 443, "protocol": "6", "interface": eni}]
    with open("approved.json", "w", encoding="utf-8") as fh:
        json.dump({"schema": "sg-tightener.approved/v2", "ips": ["10.20.33.11"], "flows": flows}, fh)
    assert sg_db.main(["import", "--regions", REGION]) == 0
    assert sg_db.main(["asset-plan", "--region", REGION, "--eni", eni, "--approved", "approved.json",
                       "--out", "asset-plan.json"]) == 0  # fmt: skip
    assert sg_db.main(["asset-propose", "--plan", "asset-plan.json", "--reason", "isolate api-a"]) == 0
    store = _db()
    (req,) = store.requests("approved")
    rid = req["id"]

    class CreateHeld(_Held):
        creates = 0

        def create_security_group(self, **kw):
            if kw.get("DryRun"):
                return self._ec2.create_security_group(**kw)
            CreateHeld.creates += 1
            n = CreateHeld.creates
            if n == 1:
                self.hold()  # the first apply is past the status check and about to create its group
            return self._ec2.create_security_group(**{**kw, "GroupName": f"{kw['GroupName']}-{n}"})

    slow = CreateHeld(estate.ec2)
    first = _Run(lambda st: sg_assets.apply(st, slow, ACCOUNT, rid, "alice"))
    assert slow.reached.wait(30)
    second = _Run(lambda st: sg_assets.apply(st, slow, ACCOUNT, rid, "bob"))
    _settled(second)
    slow.go.set()
    first.join(30)
    second.join(30)
    assert first.error is None and first.result["swapped"], first.error
    assert isinstance(second.error, sg_assets.AssetError), f"the second apply was not refused: {second.result or second.error}"
    assert f"request #{rid} is applied" in str(second.error)
    made = boto3.client("ec2", region_name=REGION).describe_security_groups(
        Filters=[{"Name": "tag:sg-tightener:request", "Values": [str(rid)]}])["SecurityGroups"]  # fmt: skip
    assert len(made) == 1, f"{len(made)} groups were created for one request"
    assert store._request(rid)["status"] == "applied"
    store.close()


def test_a_wait_for_the_region_ends_with_a_refusal_that_names_it(estate, monkeypatch):
    """A caller does not wait for ever behind another operation on its region: after $SG_TIGHTENER_LOCK_WAIT
    seconds it is refused and told what it waited for. Another region is not held up at all."""
    _wanted(estate)
    monkeypatch.setenv(sg_db.LOCK_WAIT_ENV, "1")
    holder, waiter = _db(), _db()
    try:
        with holder.region_lock(ACCOUNT, REGION):
            with waiter.region_lock(ACCOUNT, "us-east-1"):
                pass
            with pytest.raises(sg_db.Refused, match=f"another sg-tightener operation is running in {ACCOUNT} {REGION}"):
                with waiter.region_lock(ACCOUNT, REGION):
                    pass
            assert waiter.db.execute("SHOW lock_timeout").fetchone()[0] == "0", "the wait limit outlived the wait"
        with waiter.region_lock(ACCOUNT, REGION):  # released with the block: the next caller gets it at once
            pass
    finally:
        holder.close()
        waiter.close()


def _request_row(store, body):
    with store:
        return store.db.execute("INSERT INTO requests (at, account, region, proposer, reason, ticket, changes, status) "
                                "VALUES (?, ?, ?, 'tests', 'why', '', ?, 'approved') RETURNING id",
                                (sg_db._now(), ACCOUNT, REGION, json.dumps(body))).fetchone()[0]  # fmt: skip


def _tracked_write(est, st, made):
    made["tracked"].authorize_security_group_ingress(GroupId=est.groups["db"], IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.9.0.0/16"}]}])  # fmt: skip


WRITERS = {
    "a write by sg_tightener, sg_compact or sg_extend": _tracked_write,
    "their record of a group": lambda est, st, made: made["tracked"].record(est.groups["db"], restored=[], taken=[]),
    "an asset revert": lambda est, st, made: sg_assets.revert(st, est.ec2, ACCOUNT, REGION, est.enis["10.4.2.10"], "tests", "why"),
    "a block": lambda est, st, made: sg_remediate.apply_block(st, est.ec2, ACCOUNT, made["block"], "tests"),
}


@pytest.mark.parametrize("what", WRITERS)
def test_everything_that_changes_a_region_takes_its_lock(estate, monkeypatch, what):
    """Each of these changes AWS and then records it: a read of the region between the two would call the tool's
    own change an outside one. So each waits for the region, and is refused while another operation holds it."""
    assert sg_db.main(["import", "--regions", REGION]) == 0
    holder, st = _db(), _db()
    made = {"tracked": sg_db.track(estate.ec2, REGION, "sg_tightener apply", strict=False),
            "block": _request_row(st, {"kind": "block", "cidr": "203.0.113.9/32", "subnets": ["subnet-1"]})}  # fmt: skip
    before = len(st.log())
    monkeypatch.setenv(sg_db.LOCK_WAIT_ENV, "1")
    try:
        with holder.region_lock(ACCOUNT, REGION):
            with pytest.raises((sg_db.Refused, SystemExit), match="another sg-tightener operation is running"):
                WRITERS[what](estate, st, made)
        assert len(st.log()) == before, "refused before it recorded anything"
        assert ("tcp", 22, "10.9.0.0/16") not in _ingress(estate.ec2, estate.groups["db"]), "and before it changed AWS"
    finally:
        holder.close()
        st.close()


def _region_locks() -> int:
    """How many region locks are held right now, by anyone (the two-number advisory locks; the write lock is one number)."""
    with psycopg.connect(sg_db.sg_store.dsn(), autocommit=True) as con:
        return con.execute("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objsubid = 2 AND granted AND database = "
                           "(SELECT oid FROM pg_database WHERE datname = current_database())").fetchone()[0]


def test_create_group_holds_the_region_from_the_create_to_its_record(estate, monkeypatch):
    """Its first step (a read of the region) takes the lock by itself, so being refused while the region is busy
    would not show that the create and its record are under it too. Asked at the read that follows the create."""
    assert sg_db.main(["import", "--regions", REGION]) == 0
    real, held = sg_db.read_live, []

    def read_live(ec2, account, group_ids=None):
        if group_ids:  # the read back of the new group, between the create and the record
            held.append(_region_locks())
        return real(ec2, account, group_ids)

    monkeypatch.setattr(sg_db, "read_live", read_live)
    assert sg_db.main(["create-group", "--region", REGION, "--vpc", estate.vpc_id, "--name", "new",
                       "--description", "new", "--reason", "why"]) == 0  # fmt: skip
    assert held == [1], "the region was not locked between creating the group and recording it"
    assert _region_locks() == 0


def test_a_merge_holds_the_region_from_its_first_read_to_its_record(estate, monkeypatch):
    """As for create-group: the merge's own first step takes the lock and lets it go. Asked where it reads the
    interfaces it is about to move."""
    assert sg_db.main(["import", "--regions", REGION]) == 0
    st = _db()
    rid = _request_row(st, {"kind": "merge", "target": estate.groups["db"], "target_name": "db", "members": [],
                            "names": {}, "enis": {}, "need": [], "vpc": estate.vpc_id})  # fmt: skip
    real, held = sg_assets.describe_assets, []

    def describe_assets(ec2):
        held.append(_region_locks())
        return real(ec2)

    monkeypatch.setattr(sg_assets, "describe_assets", describe_assets)
    sg_remediate.apply_merge(st, estate.ec2, ACCOUNT, rid, "tests")
    assert held == [1], "the region was not locked while the merge read the interfaces it moves"
    assert st._request(rid)["status"] == "applied" and _region_locks() == 0
    st.close()


def test_an_approval_that_runs_out_during_an_apply_is_not_withdrawn_under_it(estate):
    """An apply has decided what to send and sent it. A second apply's sweep for approvals past their limit must
    wait for the first: withdrawing the request now would take out of desired a rule AWS has just been given, and
    the next apply would revoke it."""
    db = _wanted(estate)
    assert sg_db.main(["approval-expiry", "14", "--reason", "approvals go stale"]) == 0
    store = _db()
    (req,) = store.requests("approved")

    class ChangedThenHeld(_Held):
        def authorize_security_group_ingress(self, **kw):
            res = self._ec2.authorize_security_group_ingress(**kw)
            if not kw.get("DryRun"):
                self.hold()
            return res

    slow = ChangedThenHeld(estate.ec2)
    first = _Run(lambda st: sg_db.push(st, slow, ACCOUNT, REGION, "applier"))
    assert slow.reached.wait(30)
    store.db.execute("UPDATE requests SET decided_at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (req["id"],))
    second = _Run(lambda st: sg_db.cmd_apply(sg_db._build_parser().parse_args(["apply", "--region", REGION, "--yes"]), st))
    assert _settled(second) == "waiting"
    assert store._request(req["id"])["status"] == "approved", "withdrawn while the apply that is making it was running"
    slow.go.set()
    first.join(30)
    second.join(30)
    assert first.error is None and second.error is None, (first.error, second.error)
    assert store._request(req["id"])["status"] == "applied"
    assert (sg_db.IN, "tcp", 5432, 5432, "10.4.1.0/24") in store.rules(ACCOUNT, REGION, db, "desired")
    assert NEW in _ingress(estate.ec2, db) and store.pending(ACCOUNT, REGION) == []
    store.close()
