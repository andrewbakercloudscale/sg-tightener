"""Security Hub export: ASFF shape, stable ids, and archiving what is no longer open."""

import time

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

import sg_ipintel as ipintel
import sg_review
import sg_store
import sg_review_demo
import sg_securityhub as hub
import dataclasses
import sg_ou_report

NOW = "2026-11-21T10:00:00.000Z"


def test_asff_has_the_required_fields_and_limits():
    f = hub.to_asff("123456789012", "eu-west-1", "k", "critical", "t" * 300, "d" * 2000, generator="g",
                    recommendation="r" * 600, group="sg-1", now=NOW)
    for k in ("SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Types", "CreatedAt", "UpdatedAt",
              "Severity", "Title", "Description", "Resources"):
        assert k in f
    assert f["ProductArn"] == "arn:aws:securityhub:eu-west-1:123456789012:product/123456789012/default"
    assert f["Severity"] == {"Label": "CRITICAL"} and len(f["Title"]) == 256 and len(f["Description"]) == 1024
    assert len(f["Remediation"]["Recommendation"]["Text"]) == 512
    assert f["Resources"][0] == {"Type": "AwsEc2SecurityGroup", "Region": "eu-west-1", "Partition": "aws",
                                 "Id": "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-1"}
    assert hub.to_asff("1", "cn-north-1", "k", "low", "t", "d", generator="g")["ProductArn"].startswith("arn:aws-cn:")


def test_same_key_same_id_and_other_resources():
    a = hub.finding_id("1", "eu-west-1", "x")
    assert a == hub.finding_id("1", "eu-west-1", "x") != hub.finding_id("1", "eu-west-1", "y")
    assert hub.resource("1", "eu-west-1", name="vpce-svc-0abc")["Type"] == "AwsEc2VpcEndpointService"
    assert hub.resource("1", "eu-west-1", name="eni-1")["Type"] == "Other"


def test_plan_archives_findings_that_are_gone_and_only_once():
    state: dict = {}
    f1 = hub.to_asff("1", "eu-west-1", "a", "high", "A", "a", generator="g", now=NOW)
    f2 = hub.to_asff("1", "eu-west-1", "b", "high", "B", "b", generator="g", now=NOW)
    assert [f["Id"] for f in hub.plan([f1, f2], state, "1/eu-west-1", NOW)] == [f1["Id"], f2["Id"]]
    second = hub.plan([f1], state, "1/eu-west-1", NOW)
    assert [(f["Id"], f["RecordState"]) for f in second] == [(f1["Id"], "ACTIVE"), (f2["Id"], "ARCHIVED")]
    assert second[1]["Workflow"] == {"Status": "RESOLVED"} and second[1]["Title"] == "B"
    assert [f["Id"] for f in hub.plan([f1], state, "1/eu-west-1", NOW)] == [f1["Id"]]

@pytest.fixture
def tor_list(tmp_path):
    """The demo's Tor relay on the Tor exit list, whatever lists this computer has downloaded."""
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    sg_store.File(tmp_path / "ipintel" / "tor.json").write_text('["185.220.101.33"]')
    yield
    ipintel.set_data_dir(old)


def test_review_findings_from_the_demo(tor_list):
    rep = sg_review.build(sg_review_demo.build_doc(sg_review_demo.ACCOUNT, time.time(), 7), "1w",
                          internal=sg_review_demo.INTERNAL)
    fs = sg_review.hub_findings(sg_review_demo.ACCOUNT, rep, NOW)
    assert len({f["Id"] for f in fs}) == len(fs)
    labels = {f["Severity"]["Label"] for f in fs}
    assert {"CRITICAL", "HIGH", "MEDIUM", "LOW"} <= labels and "INFORMATIONAL" not in labels
    drift = next(f for f in fs if f["ProductFields"].get("sg-tightener/kind") == "drift")
    assert "Unusual Behaviors/User" in drift["Types"] and "revoke-security-group-ingress" in drift["Remediation"]["Recommendation"]["Text"]
    c2 = next(f for f in fs if f["ProductFields"].get("sg-tightener/key") == "egress-bad")
    assert "TTPs/Command and Control" in c2["Types"]
    assert sg_review.hub_findings(sg_review_demo.ACCOUNT, rep, NOW) == fs  # stable from one run to the next


def test_ou_findings():
    f = hub.from_ou_finding({"account_id": "111122223333", "account_name": "a", "region": "eu-west-1",
                             "resource_type": "SG", "resource_id": "sg-9", "cidr": "0.0.0.0/0",
                             "port_range": "22", "severity": "HIGH"}, NOW)
    assert f["AwsAccountId"] == "111122223333" and f["Severity"]["Label"] == "HIGH"
    assert f["Resources"][0]["Id"].endswith("security-group/sg-9")


ACCT, REGION = "111111111111", "us-east-1"


class FakeHub:
    def __init__(self, calls):
        self.calls = calls

    def batch_import_findings(self, Findings):
        self.calls.append(Findings)
        return {"SuccessCount": len(Findings), "FailedCount": 0}


class FakeSession:
    def __init__(self):
        self.calls = []

    def client(self, name, region_name=None):
        return FakeHub(self.calls)


def _row():
    return dataclasses.asdict(sg_ou_report.Finding(ACCT, "a", REGION, "SG", "sg-1", "0.0.0.0/0", "22", "HIGH"))


def _states(sess):
    return [f["RecordState"] for call in sess.calls for f in call]


def test_a_region_whose_scan_failed_keeps_its_findings_open(tmp_path):
    state, sess = str(tmp_path / "s.json"), FakeSession()
    sg_ou_report.send_to_securityhub([_row()], {ACCT: sess}, state, [REGION])
    sess.calls.clear()
    errors = [{"account_id": ACCT, "region": REGION, "stage": "scan", "error": "boom"}]
    sg_ou_report.send_to_securityhub([], {ACCT: sess}, state, [REGION], errors)
    assert "ARCHIVED" not in _states(sess)
    # an account-wide error (no region) also keeps them open
    sg_ou_report.send_to_securityhub([], {ACCT: sess}, state, [REGION],
                                     [{"account_id": ACCT, "region": None, "stage": "x", "error": "e"}])
    assert "ARCHIVED" not in _states(sess)
    # a clean run then archives it: the state was kept
    sg_ou_report.send_to_securityhub([], {ACCT: sess}, state, [REGION], [])
    assert _states(sess) == ["ARCHIVED"]


def test_a_failed_optional_check_does_not_stop_archiving(tmp_path):
    state, sess = str(tmp_path / "s.json"), FakeSession()
    sg_ou_report.send_to_securityhub([_row()], {ACCT: sess}, state, [REGION])
    sess.calls.clear()
    # a role without the PrivateLink permissions gets this error on every run
    errors = [{"account_id": ACCT, "region": REGION, "stage": "privatelink-services", "error": "denied",
               "optional": True}]
    sg_ou_report.send_to_securityhub([], {ACCT: sess}, state, [REGION], errors)
    assert _states(sess) == ["ARCHIVED"]


HUB_ACCT, HUB_REGION = "111122223333", "eu-west-1"


class _Hub:
    """batch_import_findings answering from a script, one entry per call: "ok", "raise" (AWS answers with an
    error), "timeout" (it arrives, but no answer comes back), "refuse" (every finding in FailedFindings) or
    "refuse-active" (only the ACTIVE ones); "no-client" makes the next client() raise. Records what arrived."""

    def __init__(self, script):
        self.script, self.calls = list(script), []

    def client(self, name, region_name=None):
        if self.script and self.script[0] == "no-client":
            self.script.pop(0)
            raise RuntimeError("could not connect")
        return self

    def batch_import_findings(self, Findings):
        what = self.script.pop(0) if self.script else "ok"
        if what == "raise":
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "BatchImportFindings")
        self.calls.append([(f["Id"], f["RecordState"]) for f in Findings])
        if what == "timeout":
            raise ReadTimeoutError(endpoint_url="https://securityhub")
        bad = [f for f in Findings if what == "refuse" or (what == "refuse-active" and f["RecordState"] == "ACTIVE")]
        return {"SuccessCount": len(Findings) - len(bad), "FailedCount": len(bad),
                "FailedFindings": [{"Id": f["Id"], "ErrorCode": "x"} for f in bad]}


def _ou_row(port):
    return {"account_id": HUB_ACCT, "account_name": "a", "region": HUB_REGION, "resource_type": "SG",
            "resource_id": "sg-1", "cidr": "0.0.0.0/0", "port_range": str(port), "severity": "HIGH"}


def _sent(h):
    return sorted((fid, s) for call in h.calls for fid, s in call)


def _ou_send(rows, script, path):
    import sg_ou_report
    h = _Hub(script)
    res = sg_ou_report.send_to_securityhub(rows, {HUB_ACCT: h}, path, [HUB_REGION])
    return h, res


@pytest.mark.parametrize("failure", ["raise", "timeout", "refuse", "no-client"])
def test_ou_report_archives_later_what_a_failed_send_did_not(failure, tmp_path):
    path = str(tmp_path / "s.json")
    _ou_send([_ou_row(22)], ["ok"], path)
    _, res = _ou_send([], [failure], path)  # the rule is gone: its archive does not get through
    assert res["archived"] == 0
    again, _ = _ou_send([], ["ok"], path)
    assert [s for _, s in _sent(again)] == ["ARCHIVED"]


def test_ou_report_keeps_an_archive_in_a_batch_that_failed_after_one_that_arrived(tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "BATCH", 1)
    path = str(tmp_path / "s.json")
    first, _ = _ou_send([_ou_row(80), _ou_row(443)], ["ok", "ok"], path)
    gone = [fid for fid, _ in _sent(first)]
    # port 22 arrives, the next archive fails, and the one after it is never sent
    second, _ = _ou_send([_ou_row(22)], ["ok", "raise"], path)
    (port22,) = [fid for fid, _ in _sent(second)]
    again, _ = _ou_send([], [], path)  # port 22 is gone too
    assert _sent(again) == sorted([(port22, "ARCHIVED")] + [(fid, "ARCHIVED") for fid in gone])


@pytest.mark.parametrize("failure", ["timeout", "raise"])
def test_a_new_finding_in_a_batch_that_raised_is_archived_later(failure, tmp_path, monkeypatch):
    monkeypatch.setattr(hub, "BATCH", 1)
    path = str(tmp_path / "s.json")
    # the first batch raises, though it may have arrived (an error can follow a retried attempt that was applied);
    # the second is never sent
    _ou_send([_ou_row(22), _ou_row(80)], [failure], path)
    later, _ = _ou_send([], ["ok"], path)
    port22 = hub.from_ou_finding(_ou_row(22))["Id"]
    assert _sent(later) == [(port22, "ARCHIVED")], "only the one that may be ACTIVE in Security Hub"


def test_a_finding_refused_every_time_keeps_only_itself_in_the_state(tmp_path):
    path = str(tmp_path / "s.json")
    _ou_send([_ou_row(22), _ou_row(80)], ["ok"], path)
    # port 80 is gone and its archive arrives; port 22 is refused, as it is on every run
    _, res = _ou_send([_ou_row(22)], ["refuse-active"], path)
    assert res["archived"] == 1 and res["failed"] == 1
    again, res = _ou_send([_ou_row(22)], ["refuse-active"], path)
    assert all(s == "ACTIVE" for _, s in _sent(again)), "an archive that arrived is not sent again"
    assert res["archived"] == 0


def test_a_new_finding_that_was_refused_is_not_archived_later(tmp_path):
    path = str(tmp_path / "s.json")
    _ou_send([_ou_row(22)], ["refuse"], path)
    later, _ = _ou_send([], ["ok"], path)
    assert later.calls == [], "it never arrived, so there is nothing to archive"


def test_push_hub_archives_later_what_security_hub_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_review, "_dir", lambda: tmp_path)
    a = hub.to_asff(HUB_ACCT, HUB_REGION, "a", "high", "A", "a", generator="g", now=NOW)
    sg_review.push_hub(_Hub(["ok"]), HUB_ACCT, [a])
    res = sg_review.push_hub(_Hub(["refuse"]), HUB_ACCT, [])
    assert res["failed"] == 1 and res["archived"] == 0
    again = _Hub([])
    assert sg_review.push_hub(again, HUB_ACCT, [])["archived"] == 1
    assert again.calls == [[(a["Id"], "ARCHIVED")]]


@pytest.mark.parametrize("failure", ["raise", "no-client"])
def test_push_hub_keeps_what_other_regions_sent_when_one_raises(failure, tmp_path, monkeypatch):
    monkeypatch.setattr(sg_review, "_dir", lambda: tmp_path)
    a = hub.to_asff(HUB_ACCT, "eu-west-1", "a", "high", "A", "a", generator="g", now=NOW)
    c = hub.to_asff(HUB_ACCT, "us-east-1", "c", "high", "C", "c", generator="g", now=NOW)
    sg_review.push_hub(_Hub(["ok", "ok"]), HUB_ACCT, [a, c])
    b = hub.to_asff(HUB_ACCT, "eu-west-1", "b", "high", "B", "b", generator="g", now=NOW)
    # a is gone and b is new in eu-west-1 (sent first); c is gone, and us-east-1 raises
    res = sg_review.push_hub(_Hub(["ok", failure]), HUB_ACCT, [b])
    assert res["sent"] == 2 and res["failed"] == 1 and "us-east-1" in res["errors"][0]
    again = _Hub([])
    sg_review.push_hub(again, HUB_ACCT, [])  # b gone too
    assert _sent(again) == sorted([(b["Id"], "ARCHIVED"), (c["Id"], "ARCHIVED")]), "a arrived: not sent again"
