"""analyse -> plan -> apply -> revert against a moto estate."""

from __future__ import annotations

import ipaddress
import json
from unittest import mock

import pytest

import sg_extend
import sg_tightener
from sg_tightener import AnalyseConfig, DEFAULT_LOG_FORMAT_FIELDS
from tests.fixtures.flowgen import RECOMMENDED_FIELDS, Talker, generate_records, put_s3_objects
from tests.integration.conftest import LOG_GROUP, REGION, add_cloudwatch_flow_log, window


def _talkers():
    return [
        Talker(["10.4.2.10", "10.4.2.11"], "10.4.1.20", 5432),
        Talker(["10.20.33.11", "10.20.33.12"], "10.4.2.10", 443, via="10.4.250.9"),
        Talker(["172.16.5.10"], "10.4.2.11", 443),
        Talker(["10.4.9.50"], "10.4.2.10", 9100),
        Talker(["10.66.1.2"], "10.4.1.20", 3306, action="REJECT"),
    ]


def _analyse(tmp_fields=RECOMMENDED_FIELDS, hours=48):
    cfg = AnalyseConfig(region=REGION, days=2, hours=hours, log_group=LOG_GROUP,
                        s3_bucket=None, s3_prefix=None, out_path="approved.json")
    return sg_tightener.run_analyse(cfg)


def _plan(approved):
    plan = sg_tightener.plan_from_approved(approved, REGION)
    with open("plan.json", "w", encoding="utf-8") as fh:
        json.dump(plan, fh)
    return plan


@pytest.fixture
def observed(estate):
    start, end = window()
    records = generate_records(estate.topology(_talkers()), start, end)
    add_cloudwatch_flow_log(estate, RECOMMENDED_FIELDS, records)
    return records


def test_round_trip_restores_the_exact_original_rules(estate, observed):
    before = estate.snapshot()
    approved = _analyse()
    # pkt-srcaddr: the real office clients, never the transit gateway hop.
    assert "10.20.33.11" in approved["ips"] and "10.4.250.9" not in approved["ips"]
    assert "10.66.1.2" not in approved["ips"]  # rejected only

    plan = _plan(approved)
    assert plan["region"] == REGION
    sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    tightened = estate.snapshot()
    assert tightened != before
    db = {r[3] for r in tightened[estate.groups["db"]]}
    assert "10.4.2.10/32" in db or "10.4.2.10/31" in db

    manifest = json.load(open("manifest.json", encoding="utf-8"))
    assert manifest["complete"] is True
    assert manifest["integrity"]["by"].startswith("arn:aws:")  # signed by the caller
    assert sg_tightener.verify(manifest)[0] == "ok"
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before  # descriptions included


def test_revert_refuses_an_edited_manifest(estate, observed):
    approved = _analyse()
    plan = _plan(approved)
    sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    with open("manifest.json", encoding="utf-8") as fh:
        manifest = json.load(fh)
    manifest["groups"][0]["revoked"][0]["IpRanges"] = [{"CidrIp": "0.0.0.0/0"}]
    with open("manifest.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    tightened = estate.snapshot()
    with pytest.raises(SystemExit, match="SHA-256 does not match"):
        sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == tightened  # nothing was touched


def test_cli_plan_is_signed_and_apply_refuses_it_once_edited(estate, observed):
    _analyse()
    assert sg_tightener.main(["plan", "--region", REGION, "--approved", "approved.json", "--out", "p.json"]) == 0
    with open("p.json", encoding="utf-8") as fh:
        plan = json.load(fh)
    assert sg_tightener.verify(plan)[0] == "ok"
    plan["groups"] = plan["groups"][:1]
    with open("p.json", "w", encoding="utf-8") as fh:
        json.dump(plan, fh)
    with pytest.raises(SystemExit, match="allow-modified"):
        sg_tightener.main(["apply", "--plan", "p.json", "--yes"])


def _granted(plan, group_id):
    g = next(g for g in plan["groups"] if g["group_id"] == group_id)
    return {(p["FromPort"], ipaddress.ip_network(r["CidrIp"])) for p in g["authorise"] for r in p["IpRanges"]}


def _reaches(granted, ip, port=None):
    return any(ipaddress.ip_address(ip) in n for p, n in granted if port in (None, p))


def test_a_group_only_gets_sources_that_reached_it(estate, observed):
    """Regression: approved.json held source IPs only, so the database on
    5432 was granted the office clients that only ever called the API on 443."""
    _plan(_analyse())
    plan = json.load(open("plan.json", encoding="utf-8"))
    assert plan["attribution"] == "per-group"
    db = _granted(plan, estate.groups["db"])
    assert not _reaches(db, "10.20.33.11")
    assert _reaches(db, "10.4.2.10", 5432)
    api = _granted(plan, estate.groups["api"])
    assert _reaches(api, "10.20.33.11", 443)
    # Port matching inside one group: the metrics scraper only hit 9100.
    assert _reaches(api, "10.4.9.50", 9100) and not _reaches(api, "10.4.9.50", 443)


def test_approved_json_records_each_destination(estate, observed):
    _analyse()
    approved = json.load(open("approved.json", encoding="utf-8"))
    assert approved["schema"] == sg_tightener.APPROVED_SCHEMA_V2
    flows = {(f["src"], f["dst"], f["dstport"], f["protocol"]) for f in approved["flows"]}
    assert ("10.20.33.11", "10.4.2.10", 443, "6") in flows
    assert ("10.4.2.10", "10.4.1.20", 5432, "6") in flows
    assert not any(f[0] == "10.66.1.2" for f in flows)  # rejected only
    assert approved["ips"] == sorted({f[0] for f in flows})


def test_old_approved_json_still_plans_per_rule_with_a_warning(estate, observed, caplog):
    approved = _analyse()
    old = {k: v for k, v in approved.items() if k != "flows"}
    old["schema"] = sg_tightener.APPROVED_SCHEMA_V1
    with caplog.at_level("WARNING", logger="sg_tightener"):
        plan = _plan(old)
    assert "per rule, not per group" in caplog.text
    assert plan["attribution"] == "per-rule"
    # The old behaviour, unchanged: the database keeps the office clients.
    assert _reaches(_granted(plan, estate.groups["db"]), "10.20.33.11", 5432)


def test_destination_with_no_known_interface_is_kept_per_rule(estate, caplog):
    """A destination that matches no interface (deleted, replaced, another
    account) cannot be tied to a group, so its sources stay on every group
    whose rule admits them, and the plan says so."""
    start, end = window()
    records = generate_records(estate.topology([
        Talker(["10.4.2.10"], "10.4.1.20", 5432),
        Talker(["10.30.0.5"], "10.4.7.99", 5432),   # no interface has 10.4.7.99
    ]), start, end)
    add_cloudwatch_flow_log(estate, RECOMMENDED_FIELDS, records)
    approved = _analyse()
    with caplog.at_level("WARNING", logger="sg_tightener"):
        plan = _plan(approved)
    assert plan["unattributed_destinations"] == ["10.4.7.99"] and plan["logged_by_missing_interface"] == []
    assert "match no network interface" in caplog.text and "are held by an interface in" not in caplog.text
    reused = {**approved, "flows": approved["flows"] + [{**approved["flows"][0], "dst": "10.4.1.20", "interface": "eni-0deleted"}]}
    with caplog.at_level("WARNING", logger="sg_tightener"):
        assert sg_tightener.plan_from_approved(reused, REGION)["logged_by_missing_interface"] == ["10.4.1.20"]
    assert "1 of those destination(s) are held by an interface in %s now" % REGION in caplog.text
    assert _reaches(_granted(plan, estate.groups["db"]), "10.30.0.5", 5432)
    # Still port matched: the API's 443 and 9100 rules never admitted 5432.
    api = next(g for g in plan["groups"] if g["group_id"] == estate.groups["api"])
    assert api["authorise"] == []


def test_format_without_destination_writes_ips_only(estate):
    fields = ["version", "srcaddr", "action", "pkt-srcaddr", "flow-direction"]
    start, end = window()
    records = generate_records(estate.topology(_talkers()), start, end)
    add_cloudwatch_flow_log(estate, fields, records)
    approved = _analyse()
    assert approved["schema"] == sg_tightener.APPROVED_SCHEMA_V1
    assert "flows" not in approved
    assert "10.20.33.11" in approved["ips"]


def test_every_authorised_cidr_sits_inside_a_revoked_one(estate, observed):
    plan = _plan(_analyse())
    for g in plan["groups"]:
        revoked = {(p["FromPort"], ipaddress.ip_network(r["CidrIp"]))
                   for p in g["revoke"] for r in p["IpRanges"]}
        for p in g["authorise"]:
            for r in p["IpRanges"]:
                net = ipaddress.ip_network(r["CidrIp"])
                assert any(port == p["FromPort"] and net.subnet_of(o) for port, o in revoked), net


def test_apply_refuses_a_plan_when_rules_changed_since(estate, observed):
    plan = _plan(_analyse())
    estate.ec2.authorize_security_group_ingress(
        GroupId=estate.groups["db"],
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                        "IpRanges": [{"CidrIp": "10.1.0.0/16"}]}])
    before = estate.snapshot()
    with pytest.raises(RuntimeError, match="stale"):
        sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    assert estate.snapshot() == before


def test_failure_mid_apply_lists_the_failed_call_too_and_reverts_cleanly(estate, observed):
    """The authorise that failed stays listed (an error does not prove nothing was added), and revert skips
    the rules it finds were never added."""
    before = estate.snapshot()
    plan = _plan(_analyse())
    assert len(plan["groups"]) == 2

    real_client = sg_tightener._client

    class FailingSecondAuthorise:
        def __init__(self, inner):
            self.inner, self.authorises = inner, 0

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def authorize_security_group_ingress(self, **kw):
            self.authorises += 1
            if self.authorises == 2:
                raise sg_tightener.botocore.exceptions.ClientError(
                    {"Error": {"Code": "RulesPerSecurityGroupLimitExceeded", "Message": "limit"}},
                    "AuthorizeSecurityGroupIngress")
            return self.inner.authorize_security_group_ingress(**kw)

    wrapped = FailingSecondAuthorise(real_client("ec2", REGION))
    with mock.patch.object(sg_tightener, "_client",
                           lambda s, r=None: wrapped if s == "ec2" else real_client(s, r)):
        with pytest.raises(SystemExit, match="HALTED"):
            sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")

    manifest = json.load(open("manifest.json", encoding="utf-8"))
    assert manifest["complete"] is False
    first, second = manifest["groups"]
    assert first["revoked"] and first["authorised"]
    assert second["revoked"] and second["authorised"]  # revoke done; the authorise that failed is listed too

    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


def _aws_error(code, operation, status=400):
    return sg_tightener.botocore.exceptions.ClientError(
        {"Error": {"Code": code, "Message": "made up"}, "ResponseMetadata": {"HTTPStatusCode": status}}, operation)


class Faulty:
    """The EC2 client, with ``fault(self, name, kw)`` asked before each call (it raises, or returns) and
    ``done`` holding the names of the writes that reached AWS."""

    def __init__(self, inner, fault):
        self.inner, self.fault, self.done = inner, fault, []

    def __getattr__(self, name):
        attr = getattr(self.inner, name)
        if not callable(attr) or name.startswith("_"):
            return attr

        def call(*a, **kw):
            self.fault(self, name, kw)
            res = attr(*a, **kw)
            if name in (REVOKE, AUTHORISE):
                self.done.append(name)
            return res

        return call


def _apply_with(fault, edit=lambda plan: None):
    """apply_plan over a Faulty EC2 client: (the client, what apply raised)."""
    plan = _plan(_analyse())
    edit(plan)
    real_client = sg_tightener._client
    wrapped = Faulty(real_client("ec2", REGION), fault)
    with mock.patch.object(sg_tightener, "_client", lambda s, r=None: wrapped if s == "ec2" else real_client(s, r)):
        with pytest.raises(BaseException) as raised:
            sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    return wrapped, raised.value


def _describe_fails_after(writes, exc):
    def fault(ec2, name, kw):
        if name == "describe_security_groups" and ec2.done == writes:
            raise exc
    return fault


def _answer_lost_after(writes, exc):
    """The last of ``writes`` reaches AWS and takes effect, but the caller gets ``exc`` in place of the answer."""
    def fault(ec2, name, kw):
        if name == writes[-1] and ec2.done == writes[:-1]:
            getattr(ec2.inner, name)(**kw)
            ec2.done.append(name)
            raise exc
    return fault


def _never_arrives(write, exc):
    def fault(ec2, name, kw):
        if name == write:
            raise exc
    return fault


REVOKE, AUTHORISE = "revoke_security_group_ingress", "authorize_security_group_ingress"
LOST = sg_tightener.botocore.exceptions.EndpointConnectionError(endpoint_url="https://ec2.made-up.example")


@pytest.mark.parametrize("fault", [
    _describe_fails_after([REVOKE], _aws_error("RequestLimitExceeded", "DescribeSecurityGroups", 503)),
    _describe_fails_after([REVOKE], LOST),
    _describe_fails_after([REVOKE], KeyboardInterrupt()),
    _answer_lost_after([REVOKE], _aws_error("InternalError", "RevokeSecurityGroupIngress", 500)),
    _answer_lost_after([REVOKE], LOST),
    _describe_fails_after([REVOKE, AUTHORISE], _aws_error("RequestLimitExceeded", "DescribeSecurityGroups", 503)),
    _describe_fails_after([REVOKE, AUTHORISE], _aws_error("UnauthorizedOperation", "DescribeSecurityGroups", 403)),
    _answer_lost_after([REVOKE, AUTHORISE], _aws_error("InternalError", "AuthorizeSecurityGroupIngress", 500)),
    _answer_lost_after([REVOKE, AUTHORISE], LOST),
    # the first try arrived and its answer was lost; botocore sent it again and AWS said "already there"
    _answer_lost_after([REVOKE, AUTHORISE], _aws_error("InvalidPermission.Duplicate", "AuthorizeSecurityGroupIngress")),
], ids=["revoke-then-describe-throttled", "revoke-then-describe-unreachable", "revoke-then-ctrl-c",
        "revoke-answer-server-error", "revoke-answer-lost", "authorise-then-describe-throttled",
        "authorise-then-describe-refused", "authorise-answer-server-error", "authorise-answer-lost",
        "authorise-arrived-then-retried"])  # fmt: skip
def test_a_failure_right_after_a_change_took_effect_is_in_the_manifest_and_revert_undoes_it(estate, observed, fault):
    before = estate.snapshot()
    ec2, exc = _apply_with(fault)
    assert isinstance(exc, KeyboardInterrupt) or (isinstance(exc, SystemExit) and "HALTED" in str(exc))
    assert ec2.done in ([REVOKE], [REVOKE, AUTHORISE]) and estate.snapshot() != before
    manifest = json.load(open("manifest.json", encoding="utf-8"))
    assert manifest["complete"] is False and len(manifest["groups"]) == 1
    assert manifest["groups"][0]["revoked"] and bool(manifest["groups"][0]["authorised"]) == (AUTHORISE in ec2.done)
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


def test_a_database_failure_right_after_a_revoke_is_in_the_manifest_and_revert_undoes_it(estate, observed):
    import sg_db

    before = estate.snapshot()
    real = sg_db.Store.synced

    def synced(self, account, region, gid, live, actor, tool, *a, **k):
        if tool == "sg_tightener apply":
            raise RuntimeError("server closed the connection unexpectedly")
        return real(self, account, region, gid, live, actor, tool, *a, **k)

    with mock.patch.object(sg_db.Store, "synced", synced):
        ec2, exc = _apply_with(lambda *a: None)
    assert isinstance(exc, SystemExit) and "HALTED" in str(exc) and "RuntimeError: server closed the connection" in str(exc)
    assert "Revert: sg_tightener.py revert --manifest manifest.json" in str(exc)
    assert ec2.done == [REVOKE] and estate.snapshot() != before
    assert json.load(open("manifest.json", encoding="utf-8"))["groups"][0]["revoked"]
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


@pytest.mark.parametrize("fault, done", [
    (_never_arrives(REVOKE, _aws_error("InternalError", "RevokeSecurityGroupIngress", 500)), []),
    (_never_arrives(AUTHORISE, LOST), [REVOKE]),
], ids=["revoke-never-arrived", "authorise-never-arrived"])  # fmt: skip
def test_revert_skips_a_listed_change_that_never_took_effect(estate, observed, fault, done):
    """A call whose outcome is not known stays in the manifest. When it turns out not to have happened, revert
    finds the rule already as it wants it: that is not a failure, and the rest is still undone."""
    before = estate.snapshot()
    ec2, _ = _apply_with(fault)
    assert ec2.done == done
    listed = json.load(open("manifest.json", encoding="utf-8"))["groups"][0]
    assert listed["revoked"] and bool(listed["authorised"]) == (done == [REVOKE])
    sg_tightener.revert_from_manifest("manifest.json")  # no SystemExit: nothing failed
    assert estate.snapshot() == before


def test_a_group_that_only_gains_rules_is_in_the_manifest_before_the_call_too(estate, observed):
    before = estate.snapshot()

    def only_add(plan):
        for g in plan["groups"]:
            g["revoke"], g["restore"] = [], []

    ec2, exc = _apply_with(_describe_fails_after([AUTHORISE], _aws_error("RequestLimitExceeded", "DescribeSecurityGroups", 503)), only_add)
    assert "HALTED" in str(exc) and ec2.done == [AUTHORISE] and estate.snapshot() != before
    listed = json.load(open("manifest.json", encoding="utf-8"))["groups"]
    assert len(listed) == 1 and listed[0]["authorised"] and not listed[0]["revoked"]
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


def _books(estate):
    """The inbound rules the database wants and holds for each group, and what it would still change."""
    import sg_db

    st = sg_db.Store()
    try:
        account = sg_db.account_of()[0]
        return ({g: tuple({r for r in st.rules(account, REGION, g, state) if r[0] == "in"} for state in ("desired", "synced"))
                 for g in estate.groups.values()}, st.pending(account, REGION))  # fmt: skip
    finally:
        st.close()


def test_a_second_revert_that_finds_everything_restored_puts_the_database_right(estate, observed):
    """The first revert restores a group in AWS but fails before recording it. The second finds every rule
    already as wanted and makes no call: it must still leave the database wanting what AWS holds, or the next
    sg_db apply would take the restored rules away again."""
    before = estate.snapshot()
    sg_tightener.apply_plan(_plan(_analyse()), REGION, manifest_path="manifest.json")
    real_client = sg_tightener._client
    wrapped = Faulty(real_client("ec2", REGION),
                     _describe_fails_after([REVOKE, AUTHORISE], _aws_error("RequestLimitExceeded", "DescribeSecurityGroups", 503)))
    with mock.patch.object(sg_tightener, "_client", lambda s, r=None: wrapped if s == "ec2" else real_client(s, r)):
        with pytest.raises(SystemExit, match="failed call"):
            sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before  # AWS is restored
    books, _ = _books(estate)
    assert [g for g, (desired, _) in books.items() if not desired]  # ... and the database is behind: it wants none of them
    sg_tightener.revert_from_manifest("manifest.json")
    books, pending = _books(estate)
    assert pending == [] and all(desired and desired == synced for desired, synced in books.values())
    import sg_db

    st = sg_db.Store()
    try:  # only the group that was behind is put right: the other was right and gets no entry in the audit trail
        assert st.db.execute("SELECT count(*) FROM audit WHERE action = 'desired-changed' AND origin = "
                             "'sg_tightener revert'").fetchone()[0] == 1
    finally:
        st.close()
    assert estate.snapshot() == before


def test_a_revert_that_finds_aws_restored_and_nothing_recorded_puts_the_database_right(estate, observed):
    """A revert that restored every rule and recorded none of it (it was stopped). The next finds nothing to
    do in AWS: it must stop the database wanting the tightened rules, and have it want the restored ones."""
    before = estate.snapshot()
    sg_tightener.apply_plan(_plan(_analyse()), REGION, manifest_path="manifest.json")
    with open("manifest.json", encoding="utf-8") as fh:
        for grp in json.load(fh)["groups"]:
            for call, key in ((estate.ec2.revoke_security_group_ingress, "authorised"),
                              (estate.ec2.authorize_security_group_ingress, "revoked")):
                if grp.get(key):
                    call(GroupId=grp["group_id"], IpPermissions=sg_tightener._clean_permissions(grp[key]))
    assert estate.snapshot() == before
    sg_tightener.revert_from_manifest("manifest.json")
    books, pending = _books(estate)
    assert pending == [] and all(desired and desired == synced for desired, synced in books.values())
    assert estate.snapshot() == before


def test_revert_leaves_an_outside_change_and_a_change_not_applied_yet_waiting(estate, observed):
    """Revert goes ahead whatever is waiting. It undoes the manifest's rules, in AWS and in what the database
    wants, and nothing else: taking the whole group as wanted would accept the outside rule unseen and drop the
    change not applied yet."""
    import sg_db

    before = estate.snapshot()
    sg_tightener.apply_plan(_plan(_analyse()), REGION, manifest_path="manifest.json")
    db = estate.groups["db"]
    assert sg_db.main(["add", "--region", REGION, "--group", db, "--proto", "tcp", "--port", "5432",
                       "--source", "10.99.0.0/24", "--reason", "new app subnet"]) == 0
    world = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    estate.ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[world])  # someone in the console
    sg_tightener.revert_from_manifest("manifest.json")
    books, pending = _books(estate)
    assert sorted((g, op, r[2], r[4]) for g, op, r, _ in pending) == [
        (db, "add", 5432, "10.99.0.0/24"), (db, "remove", 22, "0.0.0.0/0")]
    st = sg_db.Store()
    try:
        assert [r["status"] for r in st.requests()] == ["approved"]
        assert "adopted" not in {e["action"] for e in st.log(limit=1000)}
    finally:
        st.close()
    estate.ec2.revoke_security_group_ingress(GroupId=db, IpPermissions=[world])
    assert estate.snapshot() == before  # the manifest's rules are back


def test_revert_goes_on_to_the_other_groups_when_the_database_fails_on_one(estate, observed):
    import sg_db

    before = estate.snapshot()
    sg_tightener.apply_plan(_plan(_analyse()), REGION, manifest_path="manifest.json")
    real, calls = sg_db.Store.synced, []

    def synced(self, account, region, gid, *a, **k):
        calls.append(gid)
        if len(set(calls)) == 1:  # every record of the first group revert comes to
            raise RuntimeError("server closed the connection unexpectedly")
        return real(self, account, region, gid, *a, **k)

    with mock.patch.object(sg_db.Store, "synced", synced):
        with pytest.raises(SystemExit, match="failed call"):
            sg_tightener.revert_from_manifest("manifest.json")
    assert len(set(calls)) == 2 and estate.snapshot() == before  # both groups are back in AWS


def test_revert_restores_the_rest_when_one_rule_is_already_back_and_one_already_gone(estate, observed):
    before = estate.snapshot()
    sg_tightener.apply_plan(_plan(_analyse()), REGION, manifest_path="manifest.json")
    api = next(g for g in json.load(open("manifest.json", encoding="utf-8"))["groups"] if g["group_id"] == estate.groups["api"])
    back, gone = api["revoked"][0], api["authorised"][0]
    assert sum(len(p["IpRanges"]) for p in api["revoked"]) > 1 and sum(len(p["IpRanges"]) for p in api["authorised"]) > 1
    # someone put one old rule back by hand and took one new rule away: each call in revert now meets one rule
    # that is already as wanted
    estate.ec2.authorize_security_group_ingress(GroupId=api["group_id"], IpPermissions=[{**back, "IpRanges": back["IpRanges"][:1]}])
    estate.ec2.revoke_security_group_ingress(GroupId=api["group_id"], IpPermissions=[{**gone, "IpRanges": gone["IpRanges"][:1]}])
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


@pytest.mark.parametrize("why", [_aws_error("UnauthorizedOperation", "AuthorizeSecurityGroupIngress", 403), LOST],
                         ids=["refused", "unreachable"])
def test_revert_still_reports_a_rule_it_could_not_put_back_when_another_was_already_there(estate, observed, why, caplog):
    sg_tightener.apply_plan(_plan(_analyse()), REGION, manifest_path="manifest.json")
    api = next(g for g in json.load(open("manifest.json", encoding="utf-8"))["groups"] if g["group_id"] == estate.groups["api"])
    first, last = api["revoked"][0], api["revoked"][-1]
    assert len(first["IpRanges"]) > 1 and last is not first
    by_hand, refused = ({**first, "IpRanges": [r]} for r in first["IpRanges"][:2])
    estate.ec2.authorize_security_group_ingress(GroupId=api["group_id"], IpPermissions=[by_hand])

    def fault(ec2, name, kw):  # the second rule is refused when it is sent on its own
        if name == AUTHORISE and kw["IpPermissions"] == [refused]:
            raise why

    real_client = sg_tightener._client
    wrapped = Faulty(real_client("ec2", REGION), fault)
    with mock.patch.object(sg_tightener, "_client", lambda s, r=None: wrapped if s == "ec2" else real_client(s, r)):
        with caplog.at_level("WARNING"), pytest.raises(SystemExit, match="1 failed call"):
            sg_tightener.revert_from_manifest("manifest.json")
    # the rule itself is named, in the form that can be pasted into an AWS call
    assert f"this rule could not be settled on {api['group_id']}: {json.dumps(refused, sort_keys=True)}" in caplog.text
    now = {(r[1], r[3]) for r in estate.snapshot()[api["group_id"]]}
    assert (refused["FromPort"], refused["IpRanges"][0]["CidrIp"]) not in now
    assert (last["FromPort"], last["IpRanges"][0]["CidrIp"]) in now  # the rule after the refused one was still put back


def test_a_revoke_aws_refused_changes_nothing_and_neither_does_revert(estate, observed):
    before = estate.snapshot()
    _, exc = _apply_with(_never_arrives(REVOKE, _aws_error("UnauthorizedOperation", "RevokeSecurityGroupIngress", 403)))
    assert isinstance(exc, SystemExit) and "HALTED" in str(exc) and estate.snapshot() == before
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


def test_cli_apply_uses_the_plan_region_and_refuses_a_different_one(estate, observed, monkeypatch):
    _plan(_analyse())
    monkeypatch.setenv("AWS_REGION", "us-east-1")  # ambient region must not matter
    assert sg_tightener.main(["apply", "--plan", "plan.json", "--yes"]) == 0
    with pytest.raises(SystemExit, match="built in eu-west-1"):
        sg_tightener.main(["apply", "--plan", "plan.json", "--region", "us-east-1", "--yes"])


def test_truncated_insights_answer_is_split_not_trusted(estate, monkeypatch):
    """Regression: analyse took the first 10,000 Insights rows as the whole
    answer; the plan then revoked access for every source cut off."""
    start, end = window(hours=24)
    sources = [f"10.{8 + i // 250}.{i % 250}.1" for i in range(300)]
    records = generate_records(estate.topology([Talker(sources, "10.4.1.20", 5432, every=0.5)]), start, end)
    add_cloudwatch_flow_log(estate, DEFAULT_LOG_FORMAT_FIELDS, records)
    monkeypatch.setattr(sg_tightener, "INSIGHTS_ROW_LIMIT", 100)

    approved = _analyse(hours=24)
    assert set(approved["ips"]) == {r["src"] for r in records}
    assert len(approved["ips"]) > 100
    assert len(estate.logs.queries) > 1


def test_s3_reader_handles_gzip_headers_prefixes_and_pkt_srcaddr(estate):
    s3 = sg_tightener._client("s3", REGION)
    s3.create_bucket(Bucket="flowlogs", CreateBucketConfiguration={"LocationConstraint": REGION})
    estate.ec2.create_flow_logs(
        ResourceIds=[estate.vpc_id], ResourceType="VPC", TrafficType="ALL",
        LogDestinationType="s3", LogDestination="arn:aws:s3:::flowlogs",  # moto refuses a /prefix
        LogFormat=" ".join("${%s}" % f for f in RECOMMENDED_FIELDS))
    start, end = window(hours=6)
    records = generate_records(estate.topology(_talkers()), start, end)
    put_s3_objects(s3, "flowlogs", records, RECOMMENDED_FIELDS, prefix="AWSLogs", per_object=20)
    put_s3_objects(s3, "flowlogs", records[:5], RECOMMENDED_FIELDS, prefix="other", gz=False)

    cfg = AnalyseConfig(region=REGION, days=1, hours=6, log_group=None, s3_bucket="flowlogs",
                        s3_prefix="AWSLogs/", out_path="approved.json")
    approved = sg_tightener.run_analyse(cfg)
    expected = {r["src"] for r in records if r["action"] == "ACCEPT"}
    assert set(approved["ips"]) == expected
    assert {(f["src"], f["dst"], f["dstport"]) for f in approved["flows"]} == {
        (r["src"], r["dst"], r["dstport"]) for r in records if r["action"] == "ACCEPT"}
    assert "10.4.250.9" not in approved["ips"]
    assert approved["flow_log_check"]["verified"] is True


def test_sg_extend_only_ever_adds_rules(estate, monkeypatch):
    start, end = window(hours=6)
    records = generate_records(estate.topology([
        Talker(["10.4.5.7"], "10.4.2.10", 8443, action="REJECT"),
        Talker(["10.4.2.10"], "10.4.1.20", 5432),
    ]), start, end)
    add_cloudwatch_flow_log(estate, RECOMMENDED_FIELDS, records)
    real_client = sg_extend._client
    calls = []

    class Recorder:
        def __init__(self, inner):
            self.inner = inner

        def __getattr__(self, name):
            calls.append(name)
            return getattr(self.inner, name)

    monkeypatch.setattr(sg_extend, "_client",
                        lambda s, r=None: Recorder(real_client(s, r)) if s == "ec2" else real_client(s, r))
    before = estate.snapshot()
    rc = sg_extend.main(["--region", REGION, "--log-group", LOG_GROUP, "--hours", "6", "--yes"])
    assert rc in (0, None)
    assert "authorize_security_group_ingress" in calls
    assert not any(c.startswith("revoke") for c in calls)
    after = estate.snapshot()
    api = estate.groups["api"]
    added = set(after[api]) - set(before[api])
    assert [(r[2], r[3]) for r in added] == [(8443, "10.4.5.7/32")]
    for gid in before:
        assert set(before[gid]) <= set(after[gid])


def test_sg_diagnose_reads_exactly_the_requested_hours(estate, monkeypatch):
    """Regression: --hours was turned into whole days, so --hours 2 read 24."""
    import sg_diagnose
    add_cloudwatch_flow_log(estate, RECOMMENDED_FIELDS, [])
    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")
    sg_diagnose.main(["--region", REGION, "--log-group", LOG_GROUP, "--hours", "2"])
    (_query, qstart, qend), = estate.logs.queries
    assert qend - qstart == 2 * 3600


def test_approved_json_records_the_flow_log_coverage(estate, observed):
    approved = _analyse()
    assert approved["flow_log_check"]["resources"] == [estate.vpc_id]


def test_all_traffic_rule_and_existing_narrow_rule_apply_and_revert(estate, observed):
    """Regressions: a "-1" rule produced FromPort/ToPort None, which boto3
    refuses; a replacement equal to an untouched /31 failed as a duplicate
    after the broad rule had already been revoked."""
    db = estate.groups["db"]
    estate.ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "172.16.0.0/12", "Description": "all from office"}]},
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
         "IpRanges": [{"CidrIp": "10.4.2.10/31", "Description": "api pinned"}]},
    ])
    before = estate.snapshot()
    plan = _plan(_analyse())
    sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    after = {(r[0], r[3]) for r in estate.snapshot()[db]}
    assert ("-1", "172.16.0.0/12") not in after        # no traffic: revoked
    assert ("tcp", "10.4.2.10/31") in after            # kept once, not duplicated
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


def test_group_in_a_vpc_without_flow_logs_is_not_planned(estate, observed):
    vpc2 = estate.ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    gid = estate.ec2.create_security_group(GroupName="dark", Description="d", VpcId=vpc2)["GroupId"]
    estate.ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}])
    plan = _plan(_analyse())
    assert gid not in {g["group_id"] for g in plan["groups"]}
    assert gid in {g["group_id"] for g in plan["skipped_groups"]}


def test_privatelink_provider_group_is_not_planned(estate, observed, monkeypatch):
    api = estate.groups["api"]
    arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/api/0123456789abcdef"
    monkeypatch.setattr(sg_tightener, "_list_privatelink_services", lambda region: (
        [{"ServiceId": "vpce-svc-1", "NetworkLoadBalancerArns": [arn]}],
        [{"LoadBalancerArn": arn, "SecurityGroups": [api]}]))
    plan = _plan(_analyse())
    assert api not in {g["group_id"] for g in plan["groups"]}
    assert estate.groups["db"] in {g["group_id"] for g in plan["groups"]}
    skipped = {g["group_id"]: g["reason"] for g in plan["skipped_groups"]}
    assert "PrivateLink" in skipped[api]


def test_sg_compact_revert_restores_descriptions(estate):
    """Regression: compact plans had no restore list, so revert re-added the
    merged rules without their descriptions."""
    import sg_compact

    db = estate.groups["db"]
    estate.ec2.authorize_security_group_ingress(GroupId=db, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 6379, "ToPort": 6379, "IpRanges": [
            {"CidrIp": "10.4.0.0/24", "Description": "cache clients a"},
            {"CidrIp": "10.4.1.0/24", "Description": "cache clients b"}]}])
    before = estate.snapshot()
    sgs = sg_tightener._list_security_groups(REGION)
    plan = sg_compact.build_compact_plan(sgs, ratio=0.5, max_rules=60, region=REGION)
    assert plan["groups"], "expected the two /24s to merge"
    sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    assert estate.snapshot() != before
    sg_tightener.revert_from_manifest("manifest.json")
    assert estate.snapshot() == before


def _run_extend(estate, talkers, *extra):
    start, end = window(hours=6)
    add_cloudwatch_flow_log(estate, RECOMMENDED_FIELDS,
                            generate_records(estate.topology(talkers), start, end))
    before = estate.snapshot()
    rc = sg_extend.main(["--region", REGION, "--log-group", LOG_GROUP, "--hours", "6",
                         "--yes", *extra])
    after = estate.snapshot()
    return rc, {g: set(after[g]) - set(before[g]) for g in before}


def test_sg_extend_aws_service_prefix_only_reaches_the_group_it_hit(estate, monkeypatch):
    """Regression: AWS-service summaries were added to EVERY discovered group,
    so the api group got the EC2 regional prefix on the database port."""
    monkeypatch.setattr(sg_extend, "load_aws_ip_ranges", lambda **kw: [
        {"ip_prefix": "3.5.140.0/22", "region": REGION, "service": "EC2"}])
    rc, added = _run_extend(estate, [
        Talker(["3.5.140.42"], "10.4.1.20", 5432, action="REJECT"),
        Talker(["10.4.5.7"], "10.4.2.10", 8443, action="REJECT"),
    ], "--include-public")
    assert rc == 0
    assert {(r[2], r[3]) for r in added[estate.groups["db"]]} == {(5432, "3.5.140.0/22")}
    assert {(r[2], r[3]) for r in added[estate.groups["api"]]} == {(8443, "10.4.5.7/32")}


def test_sg_extend_overlapping_vpc_gets_nothing(estate):
    vpc2 = estate.ec2.create_vpc(CidrBlock="10.4.0.0/16")["Vpc"]["VpcId"]
    sub2 = estate.ec2.create_subnet(VpcId=vpc2, CidrBlock="10.4.0.0/20")["Subnet"]["SubnetId"]
    other = estate.ec2.create_security_group(GroupName="twin", Description="t", VpcId=vpc2)["GroupId"]
    estate.ec2.create_network_interface(SubnetId=sub2, PrivateIpAddress="10.4.2.10", Groups=[other])
    estate.groups["twin"] = other
    rc, added = _run_extend(estate, [Talker(["10.4.5.7"], "10.4.2.10", 8443, action="REJECT")])
    assert rc == 0
    assert added[other] == set()
    assert {(r[2], r[3]) for r in added[estate.groups["api"]]} == {(8443, "10.4.5.7/32")}


def test_sg_extend_unknown_explicit_group_is_reported_not_fatal(estate):
    rc, added = _run_extend(estate, [Talker(["10.4.5.7"], "10.4.2.10", 8443, action="REJECT")],
                            "--groups", f"{estate.groups['api']},sg-0123456789abcdef0")
    assert rc == 0
    assert {(r[2], r[3]) for r in added[estate.groups["api"]]} == {(8443, "10.4.5.7/32")}
    manifest = json.load(open(next(p for p in __import__("os").listdir(".") if p.startswith("sg_extend-")), encoding="utf-8"))
    status = {g["group_id"]: g["status"] for g in manifest["groups"]}
    assert status["sg-0123456789abcdef0"] == "NOT_FOUND" and manifest["complete"] is True


def test_sg_diagnose_finds_what_the_tightening_broke(estate, observed, monkeypatch, capsys):
    """Regression: a source still allowed by ANY rule in ANY group (here the
    API's 10.0.0.0/8 on 443) was treated as covered, so the database
    refusing it after tightening never showed up."""
    import sg_diagnose
    from tests.fixtures.flowgen import FakeLogs

    plan = _plan(_analyse())
    sg_tightener.apply_plan(plan, REGION, manifest_path="manifest.json")
    start, end = window(hours=2)
    estate.logs = FakeLogs(generate_records(estate.topology([
        Talker(["10.30.0.5"], "10.4.1.20", 5432, action="REJECT"),   # batch job, cut off
    ]), start, end), RECOMMENDED_FIELDS)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
    rc = sg_diagnose.main(["--region", REGION, "--log-group", LOG_GROUP, "--hours", "2",
                           "--manifest", "manifest.json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "10.30.0.5 -> 10.4.1.20 tcp/5432" in out and "CAUSED BY TIGHTENING" in out
    assert f"--groups {estate.groups['db']}" in out and "--ports 5432" in out
    approved = json.load(open("approved.json", encoding="utf-8"))
    assert any(f["src"] == "10.30.0.5" and f["dstport"] == 5432 for f in approved["flows"])
