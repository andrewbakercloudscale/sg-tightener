"""Security Hub export: ASFF shape, stable ids, and archiving what is no longer open."""

import time

import pytest

import sg_ipintel as ipintel
import sg_review
import sg_store
import sg_review_demo
import sg_securityhub as hub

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


ACCT, REGION = "111122223333", "eu-west-1"


class _Hub:
    """batch_import_findings that answers from a script: "ok", "refuse" (every finding in FailedFindings) or
    "raise", one entry per call; records what each call was sent."""

    def __init__(self, script):
        self.script, self.calls = list(script), []

    def client(self, name, region_name=None):
        return self

    def batch_import_findings(self, Findings):
        what = self.script.pop(0) if self.script else "ok"
        if what == "raise":
            raise RuntimeError("AccessDeniedException")
        self.calls.append([(f["Id"], f["RecordState"]) for f in Findings])
        if what == "refuse":
            return {"SuccessCount": 0, "FailedCount": len(Findings),
                    "FailedFindings": [{"Id": f["Id"], "ErrorCode": "x"} for f in Findings]}
        return {"SuccessCount": len(Findings), "FailedCount": 0}


def _row(port):
    return {"account_id": ACCT, "account_name": "a", "region": REGION, "resource_type": "SG", "resource_id": "sg-1",
            "cidr": "0.0.0.0/0", "port_range": str(port), "severity": "HIGH"}


@pytest.mark.parametrize("failure", ["raise", "refuse"])
def test_ou_report_archives_later_what_a_failed_send_did_not(failure, tmp_path):
    import sg_ou_report
    path = str(tmp_path / "s.json")
    sg_ou_report.send_to_securityhub([_row(22)], {ACCT: _Hub(["ok"])}, path, [REGION])
    sg_ou_report.send_to_securityhub([], {ACCT: _Hub([failure])}, path, [REGION])  # the rule is gone: archive fails
    again = _Hub(["ok"])
    sg_ou_report.send_to_securityhub([], {ACCT: again}, path, [REGION])
    assert [s for call in again.calls for _, s in call] == ["ARCHIVED"]


def test_ou_report_keeps_what_the_first_batch_delivered_when_a_later_batch_fails(tmp_path, monkeypatch):
    import sg_ou_report
    monkeypatch.setattr(hub, "BATCH", 1)
    path = str(tmp_path / "s.json")
    sg_ou_report.send_to_securityhub([_row(22), _row(3389)], {ACCT: _Hub(["ok", "raise"])}, path, [REGION])
    again = _Hub([])
    sg_ou_report.send_to_securityhub([], {ACCT: again}, path, [REGION])
    assert sorted(s for call in again.calls for _, s in call) == ["ARCHIVED", "ARCHIVED"]


def test_push_hub_archives_later_what_security_hub_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_review, "_dir", lambda: tmp_path)
    a = hub.to_asff(ACCT, REGION, "a", "high", "A", "a", generator="g", now=NOW)
    sg_review.push_hub(_Hub(["ok"]), ACCT, [a])
    assert sg_review.push_hub(_Hub(["refuse"]), ACCT, [])["failed"] == 1
    again = _Hub([])
    assert sg_review.push_hub(again, ACCT, [])["archived"] == 1
    assert again.calls == [[(a["Id"], "ARCHIVED")]]
