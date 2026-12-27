"""Outbound rules that leave the account, by risk class (no AWS, no network)."""

import pytest

import sg_ipintel as ipintel
import sg_review


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    monkeypatch.setattr(sg_review, "siblings", lambda doc: [
        {"account": "222233334444", "name": "other", "vpcs": [["eu-west-1", "vpc-9", "theirs", ["10.50.0.0/16"], []]]}])
    yield
    ipintel.set_data_dir(old)


HOUR = {"r": "eu-west-1", "s": 0, "e": 3600, "st": "ok"}


def _rule(proto="-1", lo=0, hi=65535, cidrs=(), refs=(), xrefs=(), pls=()):
    return {"proto": proto, "from": lo, "to": hi, "cidrs": list(cidrs), "cidrs6": [], "refs": list(refs),
            "xrefs": list(xrefs), "pls": list(pls)}


def _doc(egress, extra_groups=None):
    groups = {"sg-app": {"name": "app", "vpc": "vpc-1", "rules": [], "egress": egress},
              "sg-idle": {"name": "idle", "vpc": "vpc-1", "rules": [], "egress": [_rule(cidrs=["0.0.0.0/0"])]},
              **(extra_groups or {})}
    enis = {"eni-a": {"kind": "RDS database", "groups": ["sg-app"], "ips": ["10.1.0.5"], "vpc": "vpc-1"},
            "eni-ep": {"kind": "vpc endpoint", "groups": ["sg-ep"], "ips": ["10.1.0.9"], "vpc": "vpc-1"}}
    pl = {"services": [], "endpoints": [{"id": "vpce-1", "service": "com.amazonaws.vpce.eu-west-1.vpce-svc-abc",
                                         "groups": ["sg-ep"], "enis": ["eni-ep"]}]}
    return {"account": "111122223333", "name": "t", "chunks": [], "regions": {"eu-west-1": {"snapshot": {
        "groups": groups, "enis": enis, "privatelink": pl, "vpcs": [{"id": "vpc-1", "cidrs": ["10.1.0.0/16"]}]}}}}


def test_outbound_rules_are_classed_riskiest_first_and_own_account_left_out():
    e = sg_review.egress_summary(_doc([
        _rule(cidrs=["0.0.0.0/0"]),
        _rule("6", 443, 443, cidrs=["198.51.100.7/32"]),
        _rule("6", 1433, 1433, cidrs=["10.0.0.0/8"]),
        _rule("6", 5432, 5432, cidrs=["10.50.3.0/24"]),
        _rule("6", 443, 443, cidrs=["10.1.2.0/24"]),  # its own VPC, no endpoint in it
        _rule("6", 443, 443, refs=["sg-ep"]),  # PrivateLink to another account's service
        _rule("6", 8080, 8090, xrefs=[{"group": "sg-x", "account": "333344445555", "peering": "pcx-1"}]),
    ]))
    got = [(r["cls"], r["dest"], r["sev"]) for r in e["rules"]]
    assert got[0] == ("internet", "0.0.0.0/0", "high")
    assert ("internet", "198.51.100.7/32", "medium") in got, "one host on one port: not too wide"
    dc = next(r for r in e["rules"] if r["cls"] == "datacentre")
    assert dc["dest"] == "10.0.0.0/8" and dc["wide"] == ["16,777,216 addresses"] and dc["accounts"] == ["222233334444"]
    assert dc["db"] and dc["sev"] == "medium"
    acct = [r for r in e["rules"] if r["cls"] == "account"]
    assert {r["dest"] for r in acct} == {"10.50.3.0/24", "sg-ep", "sg-x"}
    assert next(r for r in acct if r["dest"] == "sg-x")["wide"] == ["11 ports"]
    assert "10.1.2.0/24" not in {r["dest"] for r in e["rules"]}
    assert [r["cls"] for r in e["rules"]] == sorted((r["cls"] for r in e["rules"]), key=sg_review.EGRESS_CLASSES.index)
    assert e["by"]["internet"] == {"rules": 2, "wide": 1, "groups": 1, "enis": 1, "allow_all": 1,
                                   "why": {"all": 1, "ports": 0, "addresses": 1, "accounts": 0}}
    assert e["unattached"] == 1, "the idle group's rule is not counted"


def test_an_endpoint_in_the_own_vpc_reached_by_range_counts_as_another_account():
    e = sg_review.egress_summary(_doc([_rule("6", 443, 443, cidrs=["10.1.0.0/24"])]))
    (r,) = e["rules"]
    assert r["cls"] == "account" and "PrivateLink" in r["name"] and "vpce-svc-abc" in r["name"]


def test_outbound_fixes_name_the_group_assets_and_what_the_rule_should_be(monkeypatch):
    monkeypatch.setattr(sg_review, "tighten_prefs", lambda: {"out_rules": 10, "tolerance": 0.3})
    doc = _doc([_rule(cidrs=["0.0.0.0/0"]), _rule("6", 1433, 1433, cidrs=["10.0.0.0/8"])])
    f = sg_review.egress_fixes(doc)
    assert not f["egress_read"] and f["rules"] == 2
    g = f["groups"][0]
    assert g["group"] == "sg-app" and g["nassets"] == 1 and g["assets"][0]["kind"] == "RDS database"
    allow = next(r for r in g["rules"] if r["dest"] == "0.0.0.0/0")
    assert allow["how"] == "read" and allow["cli"] == "" and "every protocol" in allow["why"] and allow["allow_all"]
    # once outbound flow logs are read, the fix is the rules actually used, with the commands
    doc["chunks"] = [{**HOUR, "egr": [["10.1.0.5", "203.0.113.9", "eni-a", "6", 443, 40], ["10.1.0.5", "10.20.0.4", "eni-a", "6", 1433, 5]]}]
    f = sg_review.egress_fixes(doc)
    rules = {r["dest"]: r for r in f["groups"][0]["rules"]}
    assert rules["0.0.0.0/0"]["how"] == "narrow" and "what 1 hour(s) of outbound flow logs saw" in rules["0.0.0.0/0"]["fix"]
    assert {(u["proto"], u["port"]) for u in rules["0.0.0.0/0"]["should"]} == {("tcp", 443), ("tcp", 1433)}
    assert rules["10.0.0.0/8"]["should"] == [{"proto": "tcp", "port": 1433, "cidrs": ["10.20.0.4/32"], "dests": 1, "flows": 5}]
    assert "revoke-security-group-egress" in rules["10.0.0.0/8"]["cli"] and "authorize-security-group-egress" in rules["10.0.0.0/8"]["cli"]


def test_narrowing_an_outbound_icmp_rule_revokes_the_type_the_group_holds(monkeypatch):
    monkeypatch.setattr(sg_review, "tighten_prefs", lambda: {"out_rules": 10, "tolerance": 0.3})
    # type 0 with any code is saved as 0-65535, as all ICMP is: only the rule's own "icmp" tells them apart
    reply = sg_review._rule({"IpProtocol": "icmp", "FromPort": 0, "ToPort": -1, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})
    doc = _doc([{**_rule(), **reply}])
    doc["chunks"] = [{**HOUR, "egr": [["10.1.0.5", "203.0.113.9", "eni-a", "1", 0, 40]]}]
    (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
    revoke = next(ln for ln in r["cli"].splitlines() if "revoke-security-group-egress" in ln)
    assert "'IpProtocol=icmp,FromPort=0,ToPort=-1,IpRanges=[{CidrIp=0.0.0.0/0}]'" in revoke
    # what is added back is fitted to flow logs, which do not record the type: all ICMP to what was reached
    (add,) = [ln for ln in r["cli"].splitlines() if "authorize-security-group-egress" in ln]
    assert "'IpProtocol=icmp,FromPort=-1,ToPort=-1,IpRanges=[{CidrIp=203.0.113.9/32}]'" in add


@pytest.mark.parametrize("egr", [[], [["10.1.0.5", "203.0.113.9", "eni-a", "6", 443, 40]]], ids=["unused", "used"])
@pytest.mark.parametrize("st, why", [("failed", "1.0 hours failed to read"), ("cut", "row limit")])
@pytest.mark.parametrize("first", [{}, {"gone": 3}], ids=["", "another log group past its retention"])
def test_an_outbound_rule_stays_while_hours_of_its_region_are_missing(first, st, why, egr, monkeypatch):
    monkeypatch.setattr(sg_review, "tighten_prefs", lambda: {"out_rules": 10, "tolerance": 0.3})
    doc = _doc([_rule(cidrs=["0.0.0.0/0"])])

    def fix(region):
        doc["chunks"] = [{**HOUR, "egr": egr, **first}, {**HOUR, "s": 3600, "e": 7200, "st": st, "r": region, **({"egr": []} if st == "cut" else {})},
                         {**HOUR, "s": 7200, "e": 10800, "egr": []}]
        (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
        return r

    r = fix("eu-west-1")
    assert r["how"] == "wait" and why in r["fix"] and "remove it" not in r["fix"] and "revoke" not in r["cli"] and "authorize" not in r["cli"]
    assert fix("us-east-1")["how"] == ("narrow" if egr else "remove"), "another region's hours"
    doc["chunks"] = [HOUR, {**HOUR, "s": 3600, "e": 7200, "st": st}, {**HOUR, "s": 7200, "e": 10800}]
    (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
    assert r["how"] == "read" and "read --egress" in r["fix"], "never read with outbound: that comes first"


@pytest.mark.parametrize("seen", [[], [["10.1.0.5", "203.0.113.9", "eni-a", "6", 443, 40]]], ids=["unused", "used"])
@pytest.mark.parametrize("extra", [{}, {"noegr": 1}], ids=["", "another format has no outbound"])
def test_an_outbound_rule_stays_while_an_outbound_query_was_full(extra, seen, monkeypatch):
    """The inbound rows of that hour are whole: nothing changes for inbound rules."""
    monkeypatch.setattr(sg_review, "tighten_prefs", lambda: {"out_rules": 10, "tolerance": 0.3})
    doc = _doc([_rule(cidrs=["0.0.0.0/0"])])
    doc["chunks"] = [{**HOUR, "egr": []}, {**HOUR, "s": 3600, "e": 7200, "egr": seen, "ecut": 1, **extra}]
    (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
    assert r["how"] == "wait" and "row limit" in r["fix"] and r["cli"] == ""
    assert sg_review.missing_why(doc["chunks"]) == {}


def test_the_reason_names_the_outbound_traffic_where_only_that_was_not_read():
    doc = {"chunks": [{**HOUR, "egr": [], "noegr": 1}, {**HOUR, "s": 3600, "e": 7200, "st": "failed"}]}
    assert sg_review.outbound_missing(doc) == {"eu-west-1": "no hour of its outbound flow logs was read"}
    assert "no hour" not in str(sg_review.missing_why(doc["chunks"]))


def test_an_outbound_rule_stays_while_hours_are_held_without_their_outbound(monkeypatch):
    """`read --egress` over an older read: where a day fails, the older slice stays, and says nothing of outbound."""
    monkeypatch.setattr(sg_review, "tighten_prefs", lambda: {"out_rules": 10, "tolerance": 0.3})
    doc = _doc([_rule(cidrs=["0.0.0.0/0"])])
    hour = lambda n, **k: {**HOUR, "s": n * 3600, "e": (n + 1) * 3600, **k}
    doc["chunks"] = [hour(0, egr=[]), hour(1, st="cut"), hour(2, egr=[])]
    (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
    assert r["how"] == "remove", "not asked for with outbound: the owner acts on what was read"
    doc["chunks"].append(hour(1, st="failed"))
    (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
    assert r["how"] == "wait" and "1.0 hours failed to read" in r["fix"] and "failed" not in str(sg_review.missing_why(doc["chunks"]))


def test_an_outbound_rule_is_removed_only_on_hours_read_with_outbound_in_its_region(monkeypatch):
    """Slices read without outbound stay beside those read with it: how much of the read the advice rests on is said."""
    monkeypatch.setattr(sg_review, "tighten_prefs", lambda: {"out_rules": 10, "tolerance": 0.3})
    doc = _doc([_rule(cidrs=["0.0.0.0/0"])])

    def fix(*chunks):
        doc["chunks"] = [{**HOUR, **c} for c in chunks]
        (r,) = sg_review.egress_fixes(doc)["groups"][0]["rules"]
        return r["how"], r["fix"]

    plain, two = {"e": 90 * 86400}, {"e": 7200, "egr": []}
    how, text = fix(plain, two)
    assert how == "remove" and "2 hour(s) of outbound flow logs" in text
    for other in ({**two, "r": "us-east-1"}, {**two, "st": "failed"}, {**two, "gone": 1}, {**two, "gone": 2}, {**two, "noegr": 1}):
        assert fix(plain, other)[0] == "read", "no outbound was read there: nothing says the rule is unused"
    assert "read --egress" in fix(plain)[1] and "flow-direction" not in fix(plain)[1]
    assert "read --egress" not in fix({**two, "noegr": 1})[1] and "flow-direction" in fix({**two, "noegr": 1})[1], "sent round in a circle"
    how, text = fix({**two, "noegr": 1, "egr": [["10.1.0.5", "203.0.113.9", "eni-a", "6", 443, 40]]})  # one format of two asked
    assert how == "narrow" and "hour" not in text and sg_review.egress_fixes(doc)["egress_read"]
