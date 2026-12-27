"""sg_review: planning, queries, rule history, the report, the page and the CLI (no AWS, no network)."""

import copy
import json
import time
from datetime import datetime, timezone

import pytest

import sg_ipintel as ipintel
import sg_review
import sg_review as sg_flows
import sg_review_demo as demo_sg
from sg_tightener import collapse_ips_to_cidrs

NOW = datetime(2026, 11, 20, 17, 30, tzinfo=timezone.utc).timestamp()


@pytest.fixture(autouse=True, scope="module")
def _data_dir(tmp_path_factory):
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path_factory.mktemp("sgtdata"))
    yield
    ipintel.set_data_dir(old)


ACCT = demo_sg.ACCOUNT


@pytest.fixture(autouse=True)
def _rows_cap(monkeypatch):
    """The splitting tests fill the row limit: at the real 100,000 they run ten times longer for the same check.
    test_insights_paging.py tests the real limit."""
    monkeypatch.setattr(sg_review, "ROWS", 10_000)


# ------------------------------------------------------------------------------------------ planning
def test_plan_slices_hourly_six_hourly_daily_and_fills_only_the_gap():
    one = sg_review.plan(NOW, 1)
    assert all(e - s == 3600 for s, e in one)
    end = sg_review.read_end(NOW)
    assert max(e for _, e in one) == end and min(s for s, _ in one) % sg_review.SIX == 0
    week = sg_review.plan(NOW, 7)
    assert {e - s for s, e in week} == {3600, sg_review.SIX}
    month = sg_review.plan(NOW, 30)
    assert sg_review.DAY in {e - s for s, e in month}
    assert min(s for s, _ in month) % sg_review.DAY == 0
    # nothing left once read; a later read plans only the hours since
    assert sg_review.plan(NOW, 30, month) == []
    later = sg_review.plan(NOW + 3 * 3600, 30, month)
    assert sum(e - s for s, e in later) == 3 * 3600
    assert later == sorted(later, reverse=True)


def test_queries_filter_inbound_and_keep_refused_internet_sources_apart():
    fmt = "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${packets} ${bytes} ${start} ${end} ${action} ${log-status} ${flow-direction}"
    q = sg_flows.detail_query(fmt, ["10.0.0.0/16"])
    assert 'f_flow_direction = "ingress"' in q and "limit 10000" in q
    assert ("least(f_dstport + least(1, floor(f_dstport / 1024)) * greatest((f_srcport < f_dstport), "
            "greatest(0, least(1, 4 - abs(f_srcport - 9095)))) * (32768 - f_dstport), 32768)") in q
    assert "least(f_dstport, 32768)" in sg_flows.detail_query(fmt, [], fold="high")
    assert "least(f_dstport, 32768)" in sg_flows.detail_query(fmt.replace(" ${srcport}", ""), [])
    assert "f_action" not in q.split("|")[1], "refused internet connections are in the same scan"
    assert "least" not in sg_flows.detail_query(fmt, [], fold=False)
    p = sg_flows.public_query(None, ["10.0.0.0/16"])
    assert 'isIpv4InSubnet(f_dstaddr, "10.0.0.0/16")' in p and 'f_action = "REJECT" and not' in p
    assert sg_flows.detail_query("${version} ${srcaddr}", []) is None


def test_one_scan_per_slice_gives_the_connections_and_the_refused_internet_sources():
    """'i just want to do a single scan to get all the data we use': the refused-internet query scanned every
    hour a second time, doubling the bytes billed."""
    rows = [["10.1.2.3", "10.0.0.5", "eni-1", "6", 443, "ACCEPT", 9],
            ["10.9.9.9", "10.0.0.5", "eni-1", "6", 22, "REJECT", 2],
            ["198.51.100.9", "10.0.0.5", "eni-1", "6", 22, "REJECT", 5],
            ["198.51.100.9", "10.0.0.6", "eni-2", "6", 3389, "REJECT", 1],
            ["203.0.113.7", "10.0.0.5", "eni-1", "6", 443, "ACCEPT", 3]]  # fmt: skip
    kept, pub = sg_review.public_rows(rows)
    assert [r[0] for r in kept] == ["10.1.2.3", "10.9.9.9", "203.0.113.7"]
    assert pub == [["198.51.100.9", 6, 2, 2, "10.0.0.5", "eni-1", 22, "6"]]
    calls = []
    logs = _FakeLogs()
    orig = logs.start_query
    logs.start_query = lambda **kw: (calls.append(kw["queryString"]), orig(**kw))[1]
    sg_review.read_chunk(logs, "eu-west-1", 0, 3600, [{"format": None, "groups": ["g"]}], [])
    assert len(calls) == 1


def test_rule_history_event_parsing():
    ev = {"EventTime": datetime(2026, 11, 1, tzinfo=timezone.utc), "CloudTrailEvent": json.dumps({
        "eventName": "AuthorizeSecurityGroupIngress", "userIdentity": {"arn": "arn:aws:sts::1:assumed-role/r/alice"},
        "requestParameters": {"groupId": "sg-1", "ipPermissions": {"items": [
            {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}})}  # fmt: skip
    p = sg_flows.parse_event(ev)
    assert p["group"] == "sg-1" and p["added"] == [["6", 443, 443, "10.0.0.0/8"]] and p["who"] == "alice"
    by_id = {"EventTime": ev["EventTime"], "CloudTrailEvent": json.dumps({
        "eventName": "RevokeSecurityGroupIngress",
        "requestParameters": {"groupId": "sg-1", "securityGroupRuleIds": {"items": ["sgr-1"]}}})}  # fmt: skip
    assert sg_flows.parse_event(by_id)["unknown"]
    failed = {"CloudTrailEvent": json.dumps({"eventName": "AuthorizeSecurityGroupIngress", "errorCode": "Denied"})}
    assert sg_flows.parse_event(failed) is None


def test_state_at_works_back_through_changes():
    now = {("6", 22, 22, "10.200.0.0/16")}
    evs = [{"t": 100, "unknown": False, "added": [["6", 22, 22, "10.200.0.0/16"]], "removed": []},
           {"t": 101, "unknown": False, "added": [], "removed": [["6", 22, 22, "10.0.0.0/8"]]}]  # fmt: skip
    assert sg_review._state_at(now, evs, 200) == (now, True)
    assert sg_review._state_at(now, evs, 50) == ({("6", 22, 22, "10.0.0.0/8")}, True)
    state, known = sg_review._state_at(now, [{"t": 100, "unknown": True, "added": [], "removed": []}], 50)
    assert state == now and not known


def test_collapse_keeps_every_address_and_never_widens_public():
    out = collapse_ips_to_cidrs([f"10.0.1.{i}" for i in range(1, 250)] + ["8.8.8.8"])
    assert out == ["8.8.8.8/32", "10.0.1.0/24"]


def test_intervals():
    a = [ipintel.cidr_iv("10.0.0.0/8")]
    b = [ipintel.cidr_iv("10.1.0.0/16")]
    assert ipintel.size(ipintel.subtract(a, b)) == 2**24 - 2**16
    assert ipintel.intersect(a, b) == b


# ------------------------------------------------------------------------------------------- report
@pytest.fixture(scope="module")
def report():
    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    return doc, sg_review.build(doc, "3m", "", demo_sg.INTERNAL)


def test_over_provisioned_never_counts_a_seen_address(report):
    doc, rep = report
    seen = set()
    for c in doc["chunks"]:
        seen |= {r[0] for r in c["rows"]} | {r[0] for r in c["pub"]}
    ivs = ipintel.merge([(n, n) for n in map(sg_review._ip, seen) if n is not None])
    for r in rep["rules"]:
        if r.get("v6"):  # IPv6 ranges are counted in /64 subnets, tested separately
            continue
        allowed = ipintel.merge([ipintel.cidr_iv(r["source"])])
        assert r["never"] == ipintel.size(ipintel.subtract(allowed, ivs))
    assert rep["summary"]["over_now"] > 0
    assert all(v >= 0 for s in rep["series"]["over"].values() for v in s)


def test_rule_changes_move_the_over_provisioned_line(report):
    _, rep = report
    total = [sum(rep["series"]["over"][k][i] for k in sg_review.CATS) for i in range(len(rep["bins"]))]
    assert len(set(total)) >= 3  # the revoke, the tightening, then the wide batch rule added back
    assert {m["event"] for m in rep["markers"]} >= {"AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress"}


def test_rules_statuses_and_suggestions(report):
    _, rep = report
    by = {(r["gname"], r["source"]): r for r in rep["rules"]}
    assert by[("public-alb", "0.0.0.0/0")]["status"] == "open"
    assert by[("payments-db", "172.16.0.0/12")]["status"] == "unused"
    db = next(r for (g, s), r in by.items() if g == "payments-db" and s != "172.16.0.0/12")
    assert db["status"] == "tighten" and db["suggest"]
    # the suggestion keeps every address seen on the group, the DR replica included
    sugg = ipintel.merge([ipintel.cidr_iv(c) for c in db["suggest"]])
    for x in db["top"]:
        n = sg_review._ip(x["src"])
        assert any(a <= n <= b for a, b in sugg)
    assert by[("partner-sftp", "203.0.113.0/24")]["status"] == "tighten"


def test_sources_are_labelled_and_dr_shows_apart(report):
    _, rep = report
    cats = {x["cat"] for x in rep["refused"]}
    assert {"datacentre", "aws", "saas", "internet"} <= cats
    acl = next(x for x in rep["refused"] if x["src"] == "10.200.9.9")
    assert acl["name"] == "Behind VPN Johannesburg DC" and acl["targets"][0]["by"].startswith("Network ACL")
    assert any(x["cat"] == "aws" and "Route 53" in x["name"] for x in rep["refused"])
    assert any(x["sweep"] for x in rep["refused"])
    assert rep["suggestions"] and rep["suggestions"][0]["cidrs"]
    older = [x for x in rep["active"] if not x["today"]]
    assert older and any(x["days"] <= 3 for x in older)
    assert sum(rep["series"]["active_older"]["internal"]) > 0
    # replies to the account's own connections never count as active
    assert not any(x["src"] == "52.95.110.1" for x in rep["active"])


def test_one_day_of_evidence_is_acted_on_the_person_decides_when():
    """Owner's decision: a day of flow logs is enough to tighten and to call a rule unused. What runs less often
    is refused, shows on Rejected traffic, and Propose allowing opens it again."""
    doc = demo_sg.build_doc(ACCT, time.time(), 1)
    rep = sg_review.build(doc, "24h", "")
    assert any(r["status"] in ("unused", "tighten") for r in rep["rules"])
    assert rep["summary"]["watch"] == 0


def test_approved_json_is_sg_tightener_v2(report):
    doc, _ = report
    region = next(iter(doc["regions"]))
    a = sg_review.approved(doc, region)
    assert a["schema"] == "sg-tightener.approved/v2" and a["ips"] and a["flows"]


def _estate(*ports, server=None, proto="6"):
    """One server (10.9.0.1) whose group lets 10.0.0.0/8 in on these ports, and another machine of the account (10.9.0.2)."""
    perm = lambda lo, hi: {"IpProtocol": {"6": "tcp", "17": "udp"}.get(proto, proto), **({"FromPort": lo, "ToPort": hi} if proto != "-1" else {}), "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
    perms = [perm(*(p if isinstance(p, tuple) else (p, p))) for p in ports]
    group = {"GroupId": "sg-1", "GroupName": "app", "Description": "", "VpcId": "vpc-1", "OwnerId": ACCT, "IpPermissions": perms, "IpPermissionsEgress": []}
    aws = lambda i, ip, gids: {"NetworkInterfaceId": i, "Status": "in-use", "InterfaceType": "interface", "PrivateIpAddress": ip, "PrivateIpAddresses": [{"PrivateIpAddress": ip}],
                               "Groups": [{"GroupId": g} for g in gids], "VpcId": "vpc-1", "SubnetId": "subnet-1", "Attachment": {"InstanceId": "i-1"}}
    held = lambda ip, gids: {"ips": [ip], "prefixes": [], "prefixes6": [], "ipv6": [], "groups": gids, "subnet": "subnet-1", "vpc": "vpc-1", "kind": "EC2", "desc": "", "instance": "", "public": ""}
    enis = {"eni-server": {**held("10.9.0.1", ["sg-1"]), **(server or {})}, "eni-client": held("10.9.0.2", [])}
    snap = {"groups": {"sg-1": {"name": "app", "vpc": "vpc-1", "rules": [sg_review._rule(x) for x in perms], "egress": []}}, "enis": enis,
            "vpcs": [{"id": "vpc-1", "name": "", "cidrs": ["10.9.0.0/16"], "cidrs6": []}],
            "flow_logs": [{"dest": "cloud-watch-logs", "group": "g", "status": "ACTIVE", "resource": "vpc-1", "format": sg_review.DEFAULT_FORMAT, "created": 0, "traffic": "ALL", "id": "fl-1"}]}
    interfaces = [aws("eni-server", "10.9.0.1", ["sg-1"]), aws("eni-client", "10.9.0.2", [])]
    interfaces[0]["Ipv4Prefixes"] = [{"Ipv4Prefix": x} for x in enis["eni-server"]["prefixes"]]
    return group, interfaces, snap


def _page_and_plan(estate, rows):
    """What the page says of each rule, and what `plan` makes of it from the list that page offers: {first port: ...}."""
    import sg_tightener

    group, interfaces, snap = estate
    now = int(time.time()) // 3600 * 3600
    doc = sg_review.new_doc(ACCT, "test")
    doc["regions"]["eu-west-1"] = {"snapshot": snap, "query_sets": [{"format": sg_review.DEFAULT_FORMAT, "groups": ["g"]}], "history": {"events": [], "whole_since": 0, "read": True}}
    doc["chunks"] = [{"r": "eu-west-1", "s": now - 86400, "e": now, "st": "ok", "b": 0, "pub": [],
                      "rows": [[src, dst, eni, proto, port, "ACCEPT", 5] for src, dst, eni, proto, port in rows]}]
    page = {r["from"]: r["status"] for r in sg_review.build(doc, "24h", "", "")["rules"]}
    listed = sg_review.approved(doc, "eu-west-1")
    plan = sg_tightener.build_plan([group], listed["ips"], flows=listed["flows"], interfaces=interfaces, region="eu-west-1")
    removed = {x["from_port"] for g in plan["groups"] for x in g["removed_without_evidence"]}
    added = {(x["FromPort"], x["ToPort"], c["CidrIp"]) for g in plan["groups"] for x in g["authorise"] for c in x.get("IpRanges") or []}
    return page, removed, added, listed, plan


HIGH = sg_review.EPHEMERAL  # how `read` stores every port from 32768 up


def test_plan_keeps_a_client_that_is_another_interface_of_the_account():
    """The list left out every client with an address of the account: `plan` removed the rule the page calls in use."""
    rows = [("10.9.0.2", "10.9.0.1", "eni-server", "6", 5432), ("10.9.0.1", "10.9.0.2", "eni-server", "6", 6379)]
    page, removed, added, listed, _ = _page_and_plan(_estate(443, 5432, 6379), rows)
    assert page == {443: "unused", 5432: "tighten", 6379: "unused"}, "6379 is the server's own call out"
    assert removed == {443, 6379} and added == {(5432, 5432, "10.9.0.2/32")}
    assert listed["ips"] == ["10.9.0.2"]


@pytest.mark.parametrize("ip, held", [("10.9.0.1", True), ("2001:db8::1", True), ("2001:db8:0:0:0:0:0:1", True), ("10.9.7.15", True), ("10.9.7.16", False), ("2001:db8:0:0:5::9", True), ("2001:db8:0:0:6::9", False)])
def test_the_addresses_an_interface_holds(ip, held):
    e = {"ips": ["10.9.0.1"], "ipv6": ["2001:db8::1"], "prefixes": ["10.9.7.0/28"], "prefixes6": ["2001:db8:0:0:5::/80"]}
    assert sg_review._holds(e, ip) is held


def test_plan_keeps_a_client_of_an_address_in_a_delegated_prefix():
    """The addresses of pods on EKS nodes, where a /28 is delegated to the interface."""
    estate = _estate(443, 8080, server={"prefixes": ["10.9.7.0/28"]})
    page, removed, added, _, _ = _page_and_plan(estate, [("10.1.2.3", "10.9.7.5", "eni-server", "6", 8080), ("10.1.2.4", "10.9.7.99", "eni-server", "6", 443)])
    assert page == {443: "unused", 8080: "tighten"} and removed == {443} and added == {(8080, 8080, "10.1.2.3/32")}


@pytest.mark.parametrize("proto", ["6", "17"])
@pytest.mark.parametrize("rule, first, kept", [(40000, 40000, (40000, 40000)), ((30000, 50000), 30000, (30000, 50000)), ((50000, 60000), 50000, (50000, 60000))])
def test_plan_keeps_a_rule_used_on_a_port_from_32768_up(rule, proto, first, kept):
    """Which of those ports was used is not read, so it counts for every rule that reaches them, as on the page."""
    page, removed, added, listed, _ = _page_and_plan(_estate(443, rule, proto=proto), [("10.1.2.3", "10.9.0.1", "eni-server", proto, 443), ("10.1.2.4", "10.9.0.1", "eni-server", proto, HIGH)])
    assert page == {443: "tighten", first: "tighten"} and removed == set()
    assert added == {(443, 443, "10.1.2.3/32"), (*kept, "10.1.2.4/32")}
    assert any("count for every rule that reaches those ports" in w for w in listed["flow_log_check"]["warnings"])


def test_a_rule_narrowed_to_a_low_port_keeps_its_ports_from_32768_up():
    """Two clients through one rule: the one on 31000 is no reason to cut off the one somewhere from 32768 up."""
    _, removed, added, _, _ = _page_and_plan(_estate((30000, 50000)), [("10.1.2.3", "10.9.0.1", "eni-server", "6", 31000), ("10.1.2.4", "10.9.0.1", "eni-server", "6", HIGH)])
    assert removed == set() and {(a, b) for a, b, _ in added} == {(31000, 31000), (32768, 50000)}
    assert (32768, 50000, "10.1.2.4/32") in added


def test_a_rule_whose_first_port_moved_after_the_read_keeps_its_client():
    estate = _estate(443, (40000, 45000))
    estate[0]["IpPermissions"][1]["FromPort"] = 41000  # `plan` reads the group as it is now
    _, removed, added, _, _ = _page_and_plan(estate, [("10.1.2.3", "10.9.0.1", "eni-server", "6", 443), ("10.1.2.4", "10.9.0.1", "eni-server", "6", HIGH)])
    assert removed == set() and added == {(443, 443, "10.1.2.3/32"), (41000, 45000, "10.1.2.4/32")}


def test_plan_keeps_what_a_client_used_on_a_server_that_was_replaced_since():
    """Its interface is gone, so nothing says which group it had: every rule that lets the client in keeps it."""
    rows = [("10.1.2.3", "10.9.0.77", "eni-gone", "6", 5432), ("10.1.2.4", "10.9.0.77", "eni-gone", "6", HIGH)]
    page, removed, added, _, _ = _page_and_plan(_estate(443, 5432, 40000), rows)
    assert page[443] == "unused" and "unused" not in (page[5432], page[40000]) and removed == {443}
    assert added == {(5432, 5432, "10.1.2.3/32"), (40000, 40000, "10.1.2.4/32")}


def test_a_client_in_the_account_of_a_server_that_was_replaced_counts_too():
    """The same record, from a machine of this account: a batch job that called a server which has since been replaced."""
    page, removed, added, _, _ = _page_and_plan(_estate(443, 5432), [("10.9.0.2", "10.9.0.77", "eni-gone", "6", 5432)])
    assert page[443] == "unused" and page[5432] != "unused" and removed == {443}
    assert added == {(5432, 5432, "10.9.0.2/32")}


def test_a_refused_client_is_not_on_the_list():
    group, interfaces, snap = _estate(443)
    doc = sg_review.new_doc(ACCT, "test")
    doc["regions"]["eu-west-1"] = {"snapshot": snap}
    rows = [["10.1.2.3", "10.9.0.1", "eni-server", "6", 443, "REJECT", 5], ["10.1.2.4", "10.9.0.1", "eni-server", "6", 443, "ACCEPT", 5]]
    doc["chunks"] = [{"r": "eu-west-1", "s": 0, "e": 86400, "st": "ok", "b": 0, "rows": rows}]
    assert sg_review.approved(doc, "eu-west-1")["ips"] == ["10.1.2.4"]


def test_a_record_to_a_port_from_32768_up_is_one_flow_however_many_rules_reach_it(monkeypatch):
    """An interface that is gone may have had any group of the region. One flow for each of their rules, or a look at
    every rule for each such interface, made a list of gigabytes where many short-lived tasks have come and gone."""
    rule = lambda proto, port: sg_review._rule({"IpProtocol": proto, "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]})
    _, _, snap = _estate()
    snap["groups"]["sg-1"]["rules"] = [rule("udp", 50000)]
    snap["groups"]["sg-2"] = {"name": "other", "vpc": "vpc-1", "rules": [rule("tcp", 443), *(rule("tcp", p) for p in range(40000, 40030))], "egress": []}
    asked, match = [], sg_review.port_matches
    monkeypatch.setattr(sg_review, "port_matches", lambda *a: asked.append(a) or match(*a))
    doc = sg_review.new_doc(ACCT, "test")
    doc["regions"]["eu-west-1"] = {"snapshot": snap}
    rows = [["10.1.2.3", "10.9.0.1", "eni-server", proto, HIGH, "ACCEPT", 5] for proto in ("6", "17")]  # sg-1 lets no TCP in
    rows += [["10.1.2.4", "10.9.0.77", f"eni-gone{i}", "6", HIGH, "ACCEPT", 5] for i in range(50)]
    doc["chunks"] = [{"r": "eu-west-1", "s": 0, "e": 86400, "st": "ok", "b": 0, "rows": rows}]
    got = sorted((f["src"], f["protocol"], f["dstport"], f["dstport_to"]) for f in sg_review.approved(doc, "eu-west-1")["flows"])
    assert got == [("10.1.2.3", 17, HIGH, 65535)] + [("10.1.2.4", 6, HIGH, 65535)] * 50
    assert len(asked) <= 2 + 32, "every rule of the region once"


def test_replies_that_no_rule_admits_are_not_clients():
    _, removed, added, listed, _ = _page_and_plan(_estate(443), [("10.1.2.3", "10.9.0.1", "eni-server", "6", 443), ("10.1.2.4", "10.9.0.1", "eni-server", "6", HIGH)])
    assert listed["ips"] == ["10.1.2.3"] and removed == set() and added == {(443, 443, "10.1.2.3/32")}
    assert listed["flow_log_check"]["warnings"] == []
    # a rule that lets them in is held back whole when they are all that was seen: they may be the server's own calls out
    _, removed, added, _, plan = _page_and_plan(_estate((0, 65535)), [("10.1.2.4", "10.9.0.1", "eni-server", "6", HIGH)])
    assert not removed and not added and [g["group_id"] for g in plan["skipped_groups"]] == ["sg-1"]


# ----------------------------------------------------------------------------------- page and CLI
def test_page_has_every_window_and_cannot_be_broken_out_of(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 30)
    g = doc["regions"][demo_sg.REGION]["snapshot"]["groups"]["sg-0app0000000000001"]
    g["name"] = "</script><script>alert(1)</script>"
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL)
    assert list(data["ranges"]) == list(sg_review.RANGES) and data["default"] == "1m"  # every window, read or not
    assert data["approved"][demo_sg.REGION]["schema"] == "sg-tightener.approved/v2"
    page = sg_review.render_page(data)
    assert page.count("</script>") == 3  # the data, the chart library and the page's own script
    assert "alert(1)</script>" not in page and "Chart.js v4" in page
    assert "{{DATA}}" not in page and "{{CHART_JS}}" not in page
    body = page.split('<script type="application/json" id="data">', 1)[1].split("</script>", 1)[0]
    got = json.loads(body)
    assert got["common"]["rules"] and "rules" not in got["ranges"]["1m"], "the rules are sent once, not per range"


def test_ranges_built_together_match_ranges_built_alone():
    doc = demo_sg.build_doc(ACCT, time.time(), 30)
    share: dict = {}
    for k in sg_review.RANGES:
        together = sg_review.build(doc, k, "", demo_sg.INTERNAL, share=share)
        alone = sg_review.build(doc, k, "", demo_sg.INTERNAL)
        together.pop("fit"), alone.pop("fit")
        assert json.dumps(together, sort_keys=True, default=str) == json.dumps(alone, sort_keys=True, default=str), k


def test_cli_demo_report_approved_and_forget(tmp_path, monkeypatch, capsys):
    out = tmp_path / "demo.html"
    assert sg_review.main(["--data-dir", str(tmp_path / "d"), "demo", "--offline", "--out", str(out)]) == 0
    assert "Security Group Review" in out.read_text(encoding="utf-8")
    sg_review.save(demo_sg.build_doc(ACCT, time.time(), 7))
    page = tmp_path / "r.html"
    assert sg_review.main(["--data-dir", str(ipintel.DATA_DIR), "report", "--offline", "--out", str(page)]) == 0
    assert ACCT in page.read_text(encoding="utf-8")
    ap = tmp_path / "approved.json"
    assert sg_review.main(["--data-dir", str(ipintel.DATA_DIR), "approved", "--region", demo_sg.REGION,
                           "--out", str(ap)]) == 0  # fmt: skip
    assert json.loads(ap.read_text(encoding="utf-8"))["flows"]
    assert sg_review.main(["--data-dir", str(ipintel.DATA_DIR), "reach", "10.200.4.21", "--account", ACCT]) == 0
    assert "can reach" in capsys.readouterr().out
    assert sg_review.main(["--data-dir", str(ipintel.DATA_DIR), "reach", "10.200.4.21", "--account", ACCT, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["groups"] > 0
    assert sg_review.main(["--data-dir", str(ipintel.DATA_DIR), "forget", "--account", ACCT]) == 0
    assert sg_review.load(ACCT) is None
    with pytest.raises(SystemExit):
        sg_review.main(["--data-dir", str(ipintel.DATA_DIR), "report", "--offline"])


def test_estimate_from_earlier_reads():
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    est = sg_review.estimate(doc, ACCT, [demo_sg.REGION])
    assert est["rate"] > 0 and est["ranges"][1]["missing_hours"] == 0 and est["ranges"][2]["cost"] > 0
    empty = sg_review.estimate(None, ACCT, [demo_sg.REGION])
    assert empty["rate"] is None and empty["ranges"][0]["missing_hours"] > 0


class _Sess:
    def __init__(self, logs):
        self.logs = logs

    def client(self, *_a, **_k):
        return self.logs


class _FakeLogs:
    """Logs Insights stand-in: a slice longer than an hour fills the row limit; an hour does not."""

    def __init__(self):
        self.q = {}
        self.calls = []

    def start_query(self, **kw):
        qid = f"q{len(self.q)}"
        self.q[qid] = kw
        self.calls.append((kw["endTime"] + 1 - kw["startTime"], "stats count(*) as flows, sum" in kw["queryString"]))
        return {"queryId": qid}

    def get_query_results(self, queryId):
        kw = self.q[queryId]
        span = kw["endTime"] + 1 - kw["startTime"]
        detail = "dport, f_action as action" in kw["queryString"]
        n = sg_flows.ROWS if detail and span > getattr(self, "fits", 3600) else 2
        row = [{"field": "src", "value": "10.0.0.5"}, {"field": "dst", "value": "10.0.1.1"},
               {"field": "eni", "value": "eni-1"}, {"field": "proto", "value": "6"},
               {"field": "dport", "value": "443"}, {"field": "port", "value": "443"},
               {"field": "action", "value": "ACCEPT"}, {"field": "flows", "value": "3"}]  # fmt: skip
        return {"status": "Complete", "statistics": {"bytesScanned": 1000.0}, "results": [row] * n}


def test_read_chunk_splits_a_full_slice_down_to_hours():
    logs = _FakeLogs()
    start = 1_790_000_000 // 3600 * 3600
    out = sg_review.read_chunk(logs, "eu-west-1", start, start + 4 * 3600, [{"format": None, "groups": ["g"]}], [])
    assert sorted(c["e"] - c["s"] for c in out) == [3600] * 4
    assert all(c["st"] == "ok" and len(c["rows"]) == 2 for c in out)
    assert sum(c["b"] for c in out) > 0


def test_a_busy_hour_is_split_below_an_hour_until_it_fits():
    """Two thirds of the slices of 112 accounts hit 10,000 rows at an hour (busy EKS VPCs) and were kept cut,
    which left every rule there 'not safe to act on'. Five minutes of one fitted in 4,588 rows."""
    logs = _FakeLogs()
    logs.fits = 600  # only ten minutes or less fit
    start = 1_790_000_000 // 3600 * 3600
    out = sg_review.read_chunk(logs, "eu-west-1", start, start + 3600, [{"format": None, "groups": ["g"]}], [])
    assert all(c["st"] == "ok" for c in out) and max(c["e"] - c["s"] for c in out) <= 600
    assert sorted((c["s"], c["e"]) for c in out)[0][0] == start and max(c["e"] for c in out) == start + 3600
    assert sum(c["e"] - c["s"] for c in out) == 3600


def test_an_hour_read_cut_before_is_read_again_split_and_replaced_and_the_next_read_starts_split():
    logs = _FakeLogs()
    logs.fits = 900
    start = 1_790_000_000 // 3600 * 3600
    qs = [{"format": None, "groups": ["g"]}]
    old = {"r": "eu-west-1", "s": start, "e": start + 3600, "st": "cut", "b": 5, "rows": [], "pub": [], "pc": False, "err": ""}
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"query_sets": qs}
    doc["chunks"] = [old]
    assert sg_review.coarse_cut(old)

    class Sess:
        def client(self, *_a, **_k):
            return logs

    saved = []
    orig = sg_review.save
    sg_review.save = lambda d: saved.append(1)
    try:
        sg_review.run_read(Sess(), doc, [("eu-west-1", start, start + 3600, qs, [])], 1, start + 7200)
    finally:
        sg_review.save = orig
    assert old not in doc["chunks"], "the cut hour is replaced"
    assert all(c["st"] == "ok" for c in doc["chunks"]) and sum(c["e"] - c["s"] for c in doc["chunks"]) == 3600
    assert doc["regions"]["eu-west-1"]["slice"] == 900
    assert sg_review._pieces(start, start + 3600, 900) == [(start + i * 900, start + (i + 1) * 900) for i in range(4)]
    assert sg_review._pieces(start, start + 3600, None) == [(start, start + 3600)]
    assert sg_review.cut_tasks(doc) == [], "nothing cut is left to read again"
    doc["chunks"].append({**old, "s": start - 3600, "e": start})
    assert [(t[1], t[2]) for t in sg_review.cut_tasks(doc)] == [(start - 3600 + i * 900, start - 3600 + (i + 1) * 900) for i in range(4)]
    assert sg_review.cut_tasks(doc, first_only=True) == [], "the slice length is already known"


def test_slices_of_one_read_share_the_split_that_fits_and_report_progress_within_a_slice():
    """A 7-day read showed '0 of 53' for minutes: every 3-hour slice re-queried itself whole, then in halves,
    down to the size that fits (each throwaway query billed), and progress only moved when a slice finished."""
    qs = [{"format": None, "groups": ["g"]}]
    start = 1_790_000_000 // 3600 * 3600
    slices = [(start + i * 4 * 3600, start + (i + 1) * 4 * 3600) for i in range(6)]

    def read(hint):
        logs, ticks = _FakeLogs(), []
        logs.fits = 900
        for s, e in slices:
            sg_review.read_chunk(logs, "eu-west-1", s, e, qs, [], tick=lambda b, secs: ticks.append(secs), hint=hint)
        return len(logs.calls), ticks

    alone, _ = read(None)
    shared, ticks = read({})
    assert shared < alone * 0.75 and shared <= 6 * 16 * 2 + 6, (shared, alone)  # only the first slice probes
    assert sum(ticks) == 6 * 4 * 3600 and len([t for t in ticks if t]) == 6 * 16, "progress moves per piece read"


def test_stop_cancels_the_running_queries_and_keeps_only_whole_slices():
    """Stop let the 8 running slices finish every split before stopping; now each query is cancelled."""
    logs = _FakeLogs()
    logs.fits = 900
    start = 1_790_000_000 // 3600 * 3600
    qs = [{"format": None, "groups": ["g"]}]
    stop = {"n": 0}

    def cancelled():
        stop["n"] += 1
        return stop["n"] > 6

    out = sg_review.read_chunk(logs, "eu-west-1", start, start + 4 * 3600, qs, [], cancelled, hint={})
    assert len(logs.calls) < 8, "no further queries once stopped"
    assert all(c["st"] != "failed" for c in out), "an unfinished piece is not recorded as read or failed"
    assert sg_review.read_chunk(logs, "eu-west-1", start, start + 3600, qs, [], lambda: True) == []


def test_a_region_too_busy_for_any_split_is_read_in_whole_slices_after_the_first():
    """One region overflowed 10,000 rows even per minute: the read split every slice to 11,517 one-minute
    queries, about 14 hours and US$195 (each minute query scans ~4x the bytes per hour), and was still cut."""
    logs = _FakeLogs()
    logs.fits = 10  # nothing fits
    start = 1_790_000_000 // 3600 * 3600
    qs = [{"format": None, "groups": ["g"]}]
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"query_sets": qs}
    tasks = [("eu-west-1", start + i * 4 * 3600, start + (i + 1) * 4 * 3600, qs, []) for i in range(32)]
    orig = sg_review.save
    sg_review.save = lambda d: None
    try:
        sg_review.run_read(_Sess(logs), doc, tasks, 1, start + 40 * 3600)
    finally:
        sg_review.save = orig
    whole = [c for c in doc["chunks"] if c["e"] - c["s"] == 4 * 3600]
    assert len(whole) >= 24 and all(c["st"] == "cut" and c.get("top") for c in whole), "later slices are not split"
    assert len(logs.calls) < 32 * 2 + 8 * 40, len(logs.calls)  # at most the slices already running split once
    entry = doc["regions"]["eu-west-1"]
    assert entry.get("whole") and "slice" not in entry
    assert sg_review.cut_tasks(doc) == [], "the busiest rows of each slice are kept, not read again finer"
    assert all("sort flows desc" in sg_review.detail_query(None, [], fold=f) for f in (True, False))


def test_a_minute_slice_learned_before_is_dropped_and_the_estimate_prices_long_slices():
    start = 1_790_000_000 // 3600 * 3600
    entry = {"slice": 56, "rows": sg_review.ROWS}
    assert sg_review._whole(entry) and entry == {"whole": 1, "rows": sg_review.ROWS}
    doc = sg_review.new_doc("111122223333", "")
    doc["chunks"] = [{"r": "x", "s": start, "e": start + 3600, "st": "cut", "b": 47e9, "rows": [], "pub": []},
                     {"r": "x", "s": start + 3600, "e": start + 3656, "st": "cut", "b": 3.2e9, "rows": [], "pub": []}]
    assert round(sg_review.estimate(doc, "111122223333")["rate"] * 3600 / 1e9) == 24, "read twice before: once now"
    for c in doc["chunks"]:
        c["q1"] = 1
    assert round(sg_review.estimate(doc, "111122223333")["rate"] * 3600 / 1e9) == 47


# ------------------------------------------------------------------ port classes, attribution, extract data
def test_port_class_names_common_ports_and_ranges():
    assert sg_review.port_class("6", 22)["cls"] == "admin" and sg_review.port_class("6", 22)["risky"]
    assert sg_review.port_class("6", 443) == {"cls": "web", "name": "Web", "svc": "HTTPS", "risky": False}
    assert sg_review.port_class("17", 53)["svc"] == "DNS"
    assert sg_review.port_class("6", 5432)["cls"] == "database"
    assert sg_review.port_class("6", 445)["cls"] == "windows"
    assert sg_review.port_class("6", 31000)["cls"] == "containers"  # Kubernetes NodePort range
    assert sg_review.port_class("6", 40000)["cls"] == "high"
    assert sg_review.port_class("6", 7)["cls"] == "low"
    assert sg_review.port_class("6", 1500)["cls"] == "registered"
    assert sg_review.port_class("1", 0)["cls"] == "network"
    assert sg_review.rule_port_class({"proto": "-1", "from": 0, "to": 65535})["cls"] == "all"
    rng = sg_review.rule_port_class({"proto": "6", "from": 20, "to": 450})
    assert rng["cls"] == "range" and rng["risky"] and "SSH, SFTP (22)" in rng["svc"]
    assert all(c in sg_review.PORT_CLASSES for c in {v[0] for v in sg_review.PORT_SERVICES.values()})


def test_build_attributes_sources_and_classifies_ports(report):
    _doc, rep = report
    by_src = {x["src"]: x for x in rep["refused"]}
    scanner = next(x for x in rep["refused"] if x["src"].startswith("162.142.125."))
    assert scanner["cat"] == "internet" and scanner["as_num"] == 398324 and scanner["cc"] == "US"
    assert scanner["net"] == f"internet|{scanner['name']}"
    assert scanner["group"] == "scanner" and scanner["provider"] == "Censys" and scanner["name"] == "Censys"
    hc = by_src["54.228.16.8"]
    assert hc["cat"] == "aws" and hc["service"] == "ROUTE53_HEALTHCHECKS" and hc["range"]
    dc = by_src["10.200.4.30"]
    assert dc["cat"] == "datacentre" and dc["range"] == "10.200.0.0/16"
    t = dc["targets"][0]
    assert t["port"] == 9092 and t["pc"]["cls"] == "messaging" and t["region"] == demo_sg.REGION and t["vpc"]
    assert rep["groups"]["sg-0bat0000000000005"]["name"] == "batch-workers"
    # the class series count each refused source once per class and period, and add up with the kind series
    cls = rep["series"]["by_class"]["refused"]
    assert "admin|internet" in cls and "messaging|datacentre" in cls
    nets = rep["series"]["by_net"]["refused"]
    assert sum(n["sources"] for n in nets) == rep["summary"]["refused"]
    for i in range(len(rep["bins"])):
        assert sum(n["data"][i] for n in nets) == sum(rep["series"]["refused"][c][i] for c in sg_review.CATS)
    groups = rep["series"]["by_group"]["refused"]
    assert "scanner" in groups and "internal" in groups
    for i in range(len(rep["bins"])):
        assert sum(d[i] for d in groups.values()) == sum(rep["series"]["refused"][c][i] for c in sg_review.CATS)
    assert all(n["group"] for n in nets if not n["key"].endswith("|*"))
    ports = {(p["proto"], p["port"]): p for p in rep["ports"]}
    assert ports[("6", 3389)]["refused"].get("internet") and ports[("6", 3389)]["risky"]
    assert ports[("6", 443)]["active"]
    assert all("pc" in r for r in rep["rules"])


def test_page_carries_the_port_classes_and_extract_dialog(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL)
    assert {c["key"] for c in data["port_classes"]} == set(sg_review.PORT_CLASSES)
    types = {t["key"]: t for t in data["source_types"]}
    assert set(types) == set(sg_review.SOURCE_TYPES) and types["security"]["kind"] == "saas" and types["security"]["note"]
    page = sg_review.render_page(data)
    assert 'id="btnExtract"' in page and 'id="xr"' in page and 'id="chPortsRefused"' in page


# ------------------------------------------------------------------------------------- source types
@pytest.mark.parametrize("asn,owner,want", [
    (398324, "CENSYS-ARIN-01 - Censys, Inc.", ("Censys", "scanner")),
    (None, "SHODAN-SCAN Shodan LLC", ("Shodan", "scanner")),
    (53813, "ZSCALER-INC", ("Zscaler", "security")),
    (1, "ZSCALER-EMEA Zscaler Switzerland GmbH", ("Zscaler", "security")),
    (1, "TORSERVERS-NET Stiftung Erneuerbare Freiheit", ("Tor exit", "anon")),
    (1, "DIGITALOCEAN-ASN - DigitalOcean, LLC", ("DigitalOcean", "hosting")),
    (1, "CLOUDFLARENET - Cloudflare, Inc.", ("Cloudflare", "cdn")),
    (1, "GITHUB - GitHub, Inc.", ("GitHub", "saas")),
    (1, "INT-NETWORK IP Volume inc", ("IP Volume", "hosting")),
    (1, "GOOGLE-CLOUD-PLATFORM - Google LLC", ("Google Cloud", "hosting")),
    (1, "GOOGLE - Google LLC", ("Google", "saas")),
])  # fmt: skip
def test_org_of_names_common_providers(asn, owner, want):
    org = ipintel.org_of(asn, owner)
    assert org and org[:2] == want and org[2]


@pytest.mark.parametrize("owner", ["COMCAST-7922 - Comcast Cable", "Zoomtel Networks", "Constant Contact",
                                   "Umbrella Telecom Ltd", "Palo Alto Unified School District", ""])
def test_org_of_leaves_unknown_and_lookalike_networks_alone(owner):
    assert ipintel.org_of(64512, owner) is None


def test_feed_group_and_every_group_has_a_kind_and_note():
    assert ipintel.feed_group("Cloudflare") == "cdn" and ipintel.feed_group("GitHub (hooks)") == "saas"
    assert ipintel.feed_group("Google Cloud (a customer's server)") == "hosting"
    for g, (name, kind) in ipintel.GROUPS.items():
        assert name and kind in ("saas", "internet") and ipintel.GROUP_NOTE[g]
    for provider, group, what in ipintel.ORG_ASNS.values():
        assert provider and group in ipintel.GROUPS and what
    assert all(g in ipintel.GROUPS for _rx, _p, g, _w in ipintel.ORG_NAMES)


def test_label_gives_the_source_type_and_hosting_feeds_are_internet():
    intel = ipintel.Intel([], [("192.0.2.0/24", "Cloudflare"), ("198.51.100.0/24", "Google Cloud (a customer's server)")],
                          [("203.0.113.0", "203.0.113.255", 398324, "US", "CENSYS-ARIN-01 - Censys, Inc."),
                           ("100.64.0.0", "100.64.0.255", 64512, "GB", "Some ISP")])  # fmt: skip
    cf = intel.label("192.0.2.9")
    assert (cf["kind"], cf["group"], cf["provider"]) == ("saas", "cdn", "Cloudflare")
    gc = intel.label("198.51.100.9")
    assert (gc["kind"], gc["group"]) == ("internet", "hosting")
    sc = intel.label("203.0.113.9")
    assert (sc["kind"], sc["group"], sc["name"]) == ("internet", "scanner", "Censys") and sc["what"]
    isp = intel.label("100.64.0.9")
    assert (isp["kind"], isp["group"]) == ("internet", "other") and isp["name"].startswith("AS64512")
    # the saas share of over-provisioned holds the provider's own ranges, not anyone's hosting
    assert intel.saas_intervals() == [(ipintel.cidr_iv("192.0.2.0/24"))]


# ------------------------------------------------------------------------------- Tor list, names file
def test_tor_exit_list_is_parsed_and_wins_over_the_network_owner():
    assert ipintel.parse_tor(b"# list\n171.25.193.25\n\nnot an ip\n2001:DB8::1\n80.67.167.81\n") == [
        "171.25.193.25", "2001:db8::1", "80.67.167.81"]  # fmt: skip
    intel = ipintel.Intel([("171.25.193.0/24", "EC2", "eu-north-1")], [],
                          [("171.25.193.0", "171.25.193.255", 198093, "SE", "DFRI-AS Foreningen")],
                          ["171.25.193.25"])  # fmt: skip
    tor = intel.label("171.25.193.25")
    assert (tor["kind"], tor["group"], tor["name"], tor["asn"]) == ("internet", "anon", "Tor exit", 198093)
    assert intel.label("171.25.193.26")["kind"] == "aws" and intel.counts["tor"] == 1


def test_refresh_keeps_the_tor_list_and_get_reads_it(monkeypatch):
    monkeypatch.setattr(ipintel, "_get", lambda url, timeout=30: b"192.0.2.77\n" if url == ipintel.TOR_URL else b"x")
    got = ipintel.refresh(force=True)
    assert got.get("tor") == 1
    assert ipintel.get().label("192.0.2.77")["group"] == "anon"


def test_names_file_is_checked():
    names = sg_review.parse_names([
        {"name": "Acme payroll", "ranges": ["203.0.113.0/24"], "asn": ["AS64500", 64501], "note": "SFTP"},
        {"name": "Cape Town DC", "type": "datacentre", "ranges": ["10.90.0.0/16"]},
    ])  # fmt: skip
    assert names[0]["type"] == "partner" and names[0]["asn"] == [64500, 64501] and str(names[0]["ranges"][0]) == "203.0.113.0/24"
    assert sg_review.parse_names({"names": []}) == [] and sg_review.parse_names(None) == []
    for bad in ([{"ranges": ["1.2.3.0/24"]}], [{"name": "x"}], [{"name": "x", "type": "friend", "asn": [1]}],
                [{"name": "x", "ranges": ["nope"]}], [{"name": "x", "type": "internal", "asn": [1]}], {"names": "x"}):  # fmt: skip
        with pytest.raises((ValueError, TypeError)):
            sg_review.parse_names(bad)


def test_names_file_names_ranges_and_as_numbers(report, tmp_path):
    doc, _rep = report
    (tmp_path / "names.yaml").write_text(
        "- name: Acme payroll\n  ranges: [203.0.113.0/24]\n  note: SFTP drop\n"
        "- name: Censys, allowed to scan\n  type: scanner\n  asn: [398324]\n"
        "- name: Cape Town DC\n  type: datacentre\n  ranges: [10.90.0.0/16]\n"
    )
    names = sg_review.load_names(tmp_path / "names.yaml")
    lab = sg_review.Labeller(doc, "", demo_sg.INTERNAL, names)
    acme = lab("203.0.113.10")
    assert (acme["cat"], acme["group"], acme["name"], acme["what"], acme["named"]) == ("saas", "partner", "Acme payroll", "SFTP drop", True)
    cz = lab("162.142.125.10")
    assert (cz["cat"], cz["group"], cz["name"], cz["as_num"]) == ("internet", "scanner", "Censys, allowed to scan", 398324)
    dc = lab("10.90.1.1")
    assert (dc["cat"], dc["name"]) == ("datacentre", "Cape Town DC")
    # the partner range moves into the SaaS and partners share of the address space
    iv = ipintel.cidr_iv("203.0.113.0/24")
    assert ipintel.size(ipintel.intersect([iv], lab.cat_iv["saas"])) == 256
    assert sum(ipintel.size(v) for v in lab.cat_iv.values()) == 2**32
    rep = sg_review.build(doc, "3m", "", demo_sg.INTERNAL, names)
    assert any(x["name"] == "Acme payroll" for x in rep["active"])


def test_names_cli_writes_an_example_then_checks_it(tmp_path):
    p = tmp_path / "names.yaml"
    assert sg_review.main(["names", "--out", str(p)]) == 0 and "Acme payroll" in p.read_text(encoding="utf-8")
    assert sg_review.main(["names", "--out", str(p)]) == 0
    assert sg_review.load_names(p)[0]["asn"] == [64500]
    with pytest.raises(SystemExit):
        sg_review.load_names(tmp_path / "missing.yaml")
    (tmp_path / "broken.yaml").write_text("- name: [unclosed\n")
    with pytest.raises(SystemExit, match="broken.yaml"):
        sg_review.load_names(tmp_path / "broken.yaml")


# ----------------------------------------------------------------------------------- tighten panel
def test_fit_model_gives_each_rule_its_sources_once_for_the_page():
    doc = demo_sg.build_doc(ACCT, time.time(), 30)
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL)
    fit = data["fit"]
    assert fit["cap"] == sg_review.FIT_CAP and all("fit" not in r for r in data["ranges"].values())
    rules = {(r["group"], r["from"], r["source"]): r for r in fit["rules"]}
    wide = rules[("sg-0app0000000000001", 443, "10.0.0.0/8")]
    assert wide["status"] == "tighten" and wide["allowed"] == 2**24 and len(wide["srcs"]) == 14
    assert all(src in fit["labels"] for src, _ in wide["srcs"]), "every kept source carries its attribution"
    assert {r["kind"] for r in fit["rules"] if r["source"] == "0.0.0.0/0"} == {"open"}
    assert all(not r["srcs"] for r in fit["rules"] if r["status"] == "unused")
    assert all(not any(k in r for k in ("keep_src", "fit_ok")) for r in fit["rules"])
    cat, _typ, name, rng = fit["labels"]["10.40.3.10"]
    assert cat == "internal" and name.startswith("Payments prod") and rng == "10.40.0.0/16"


def test_a_public_ipv4_range_of_a_16_or_wider_counts_as_open_on_every_page():
    """The pages agree with the exposure finding: 41.0.0.0/8 is as open as 0.0.0.0/0, 41.0.0.0/17 is not."""
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    snap = doc["regions"][demo_sg.REGION]["snapshot"]
    g = snap["groups"]["sg-0app0000000000001"]
    g["rules"] += [{**g["rules"][0], "cidrs": [c], "cidrs6": [], "descs": {}} for c in ("41.0.0.0/8", "41.0.0.0/17")]
    rep = sg_review.build(doc, internal=demo_sg.INTERNAL)
    rules = {r["source"]: r for r in rep["rules"]}
    assert "reach" in rules["41.0.0.0/8"] and "reach" not in rules["41.0.0.0/17"]
    kinds = {r["source"]: r["kind"] for r in rep["fit"]["rules"]}
    assert kinds["41.0.0.0/8"] == "open" and kinds.get("41.0.0.0/17", "") != "open"

    row = {"region": "r", "group": "sg-1", "gname": "a", "ports": "tcp 22", "pc": {"risky": True, "svc": "SSH"}}
    assert sg_review.macro_row(ACCT, "demo", {"rules": [{**row, "source": "41.0.0.0/8"},
                                                        {**row, "source": "41.0.0.0/17"}]})["open"] == 1
    enis = {"eni-1": {"region": "r", "groups": ["sg-1"]}}
    (asset,) = sg_review._asset_rows(["eni-1"], {"eni-1": []}, enis, {"sg-1": {"name": "a"}}, {},
                                     [{**row, "source": "41.0.0.0/8"}, {**row, "source": "41.0.0.0/17"}], set())
    assert asset["open"] == 1
    model = {"rules": [{**row, "proto": "6", "from": 22, "to": 22, "cls": "admin", "svc": "SSH", "risky": True,
                        "cidrs": [c], "refs": []} for c in ("41.0.0.0/8", "41.0.0.0/17")], "assets": {}}
    assert sg_review.reach(model, "41.0.0.5")["summary"]["open_to_all"] == 1
    # the page works the reach out itself: each rule says which of its ranges are open
    opens = {c: r["open"] for r in sg_review.reach_model(doc)["rules"] for c in r["cidrs"] if c.startswith("41.")}
    assert opens == {"41.0.0.0/8": ["41.0.0.0/8"], "41.0.0.0/17": []}


def test_page_carries_the_tighten_panel_and_its_plan_goes_through_propose():
    import sg_db

    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    page = sg_review.render_page(sg_review.page_data(doc, "", demo_sg.INTERNAL))
    for needle in ('id="fitWrap"', 'id="fitKinds"', 'id="fitRecent"', 'id="fitRules"', "sg-tightener.plan/v1",
                   "/api/propose", "Refused sources"):
        assert needle in page, needle
    # The plan the page writes (fitPlans): revoke the rule as it is, authorise the fitted ranges.
    perm = lambda cidrs: {"IpProtocol": "6", "FromPort": 443, "ToPort": 443,
                          "IpRanges": [{"CidrIp": c, "Description": "callers"} for c in cidrs]}
    plan = {"schema": "sg-tightener.plan/v1", "account": ACCT, "region": demo_sg.REGION,
            "groups": [{"group_id": "sg-0app0000000000001", "group_name": "app",
                        "revoke": [perm(["10.0.0.0/8"])], "authorise": [perm(["10.20.1.0/24", "10.40.3.0/24"])]}]}
    got = sg_db.plan_changes(plan, ACCT)
    assert [(op, r[4]) for _, op, r, _ in got] == [("remove", "10.0.0.0/8"), ("add", "10.20.1.0/24"), ("add", "10.40.3.0/24")]
    assert {r[:4] for _, _, r, _ in got} == {(sg_db.IN, "tcp", 443, 443)}


# ----------------------------------------------------------------------------------- blast radius
def test_reach_lists_what_one_address_can_reach_by_range_and_by_group():
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    model = sg_review.reach_model(doc)
    dc = sg_review.reach(model, "10.200.4.21")  # a data centre host, over the VPN
    by = {(x["gname"], x["ports"]): x for x in dc["rows"]}
    assert by[("ops-ssh", "tcp 22")]["risky"] and by[("app-servers", "tcp 443")]["via"] == "10.0.0.0/8"
    assert len(by[("app-servers", "tcp 443")]["assets"]) == 3
    assert dc["rows"][0]["risky"], "risky ports first"
    assert dc["summary"]["open_to_all"] == 3 and dc["groups_in"] == []
    app = sg_review.reach(model, "10.20.2.11")  # an app server: its own group is known
    assert app["groups_in"] == ["sg-0app0000000000001"]
    assert ("payments-db", "tcp 5432") in {(x["gname"], x["ports"]) for x in app["rows"]}
    anyone = sg_review.reach(model, "198.51.100.200")
    assert {x["via"] for x in anyone["rows"]} == {"0.0.0.0/0"}
    v6 = sg_review.reach(model, "2001:db8:acce:10::25")
    assert [x["gname"] for x in v6["rows"]] == ["partner-sftp"]
    with pytest.raises(SystemExit):
        sg_review.reach(model, "not-an-ip")


def test_page_carries_the_blast_radius_panel():
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL)
    assert data["reach"]["rules"] and "sg-0app0000000000001" in data["reach"]["assets"]
    page = sg_review.render_page(data)
    for needle in ('id="reachWrap"', 'id="reachIp"', 'id="reachRules"', "function reachOf"):
        assert needle in page, needle


# ------------------------------------------------------------------------------------------ threat lists
def test_threat_lists_parse_spamhaus_json_and_plain_lists():
    raw = (b'{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}\n{"type":"metadata","records":1}\n'
           b"# Feodo Tracker\n162.243.103.246\n10.0.0.1\n0.0.0.0/0\n2001:678:254::/48 ; SBL2\nnot an address\n")  # fmt: skip
    assert ipintel.parse_threat(raw) == ["1.10.16.0/20", "162.243.103.246/32", "2001:678:254::/48"]


def test_threat_list_names_an_address_but_not_a_providers_shared_one():
    intel = ipintel.Intel(ipintel.SEED_AWS, ipintel.SEED_SAAS, ipintel.SEED_ASN, (), (), [
        ("162.243.103.246", "Feodo Tracker botnet C2"), ("104.20.22.42", "blocklist.de attacker"),
        ("13.244.1.1", "blocklist.de attacker"), ("1.10.16.0/20", "Spamhaus DROP")])  # fmt: skip
    c2 = intel.label("162.243.103.246")
    assert (c2["group"], c2["name"], c2["kind"]) == ("threat", "Feodo Tracker botnet C2", "internet")
    assert "command and control" in c2["what"]
    assert intel.label("1.10.17.5")["group"] == "threat"  # inside a Spamhaus DROP netblock
    assert intel.label("13.244.1.1")["group"] == "threat"  # anyone's server on EC2 is still named
    cf = intel.label("104.20.22.42")  # a CDN address carries everyone's traffic: the provider's name stays
    assert (cf["group"], cf["threat"]) == ("cdn", "blocklist.de attacker")
    assert intel.counts["threat"] == 4


def test_refresh_keeps_the_threat_lists_and_a_failed_read_keeps_the_old_copy(monkeypatch):
    feeds = {url: name for name, url in ipintel.THREAT_FEEDS}

    def fake(url, timeout=30):
        if feeds.get(url) == "Feodo Tracker botnet C2":
            return b"# C2\n162.243.103.246\n"
        if url in feeds:
            raise OSError("down")
        return b"x"

    monkeypatch.setattr(ipintel, "_get", fake)
    assert ipintel.refresh(force=True).get("threat") == 1
    assert ipintel.get().label("162.243.103.246")["name"] == "Feodo Tracker botnet C2"
    monkeypatch.setattr(ipintel, "_get", lambda url, timeout=30: (_ for _ in ()).throw(OSError("offline")))
    ipintel.refresh(force=True)
    assert ipintel.get().label("162.243.103.246")["group"] == "threat"


def test_known_malicious_sources_are_flagged_in_and_out():
    doc = demo_sg.build_doc(ACCT, time.time(), 30)
    doc["egress"] = True
    rep = sg_review.build(doc, "1m", "", demo_sg.INTERNAL, names=sg_review.parse_names(demo_sg.NAMES))
    let_in = [a for a in rep["attention"] if a.get("label") == "Known malicious let in"]
    assert let_in and let_in[0]["sev"] == "critical" and "198.51.100.66" in json.dumps(let_in[0])
    out = [p for p in rep["posture"] if p["label"] == "Outbound to a known malicious IP address"]
    assert out and out[0]["sev"] == "critical" and out[0]["name"] == "eni-0app2"
    assert "198.51.100.99 (Feodo Tracker botnet C2)" in out[0]["reason"]
    refused = next(r for r in rep["refused"] if r["src"] == "198.51.100.66")
    assert refused["verdict"]["title"] == "Known malicious IP address refused"
    rows = sg_review.refused_rows(ACCT, "demo", rep)
    assert next(r for r in rows if r["src"] == "198.51.100.66")["threat"]
    assert not next(r for r in rows if r["src"] == "198.51.100.66")["tor"]


def test_watch_always_posts_known_malicious_items():
    items = [{"kind": "refused", "label": "Refused"}, {"kind": "active", "label": "Known malicious let in"},
             {"kind": "posture", "label": "Outbound to a known malicious IP address"},
             {"kind": "active", "label": "Scan got in"}, {"kind": "drift", "label": "Opened wide"}]  # fmt: skip
    assert [i["label"] for i in sg_review.alert_items(items)] == [
        "Refused", "Known malicious let in", "Outbound to a known malicious IP address"]  # fmt: skip
    assert len(sg_review.alert_items(items, "all")) == 5


# ------------------------------------------------------------------------------------------ extract rule
def test_hosts_name_each_address_down_to_the_instance_and_its_os():
    doc = demo_sg.build_doc(ACCT, time.time(), 3)
    h = sg_review.hosts_model(doc)
    eni = h["by_ip"]["10.20.6.50"]
    kind, inst, name, os_, _typ, groups, region, _desc, *_rest = h["enis"][eni]
    assert (eni, kind, name, os_, region) == ("eni-0bat1", "EC2 instance", "batch-worker-1", "Red Hat Enterprise Linux", demo_sg.REGION)
    assert inst.startswith("i-") and "batch-workers" in groups
    assert h["by_ip"]["198.51.100.9"] == "eni-0leg1" and h["enis"]["eni-0leg1"][3] == "Windows"  # by public address too


def test_instances_are_read_with_name_and_os():
    class Ec2:
        def describe_instances(self, InstanceIds):
            return {"Reservations": [{"Instances": [
                {"InstanceId": "i-1", "Tags": [{"Key": "Name", "Value": "web-1"}], "PlatformDetails": "Windows",
                 "InstanceType": "t3.small", "ImageId": "ami-1"},
                {"InstanceId": "i-2", "InstanceType": "t3.micro"}]}]}  # fmt: skip

    errors: list = []
    got = sg_review._instances(Ec2(), ["i-1", "i-2"], errors)
    assert got["i-1"]["name"] == "web-1" and got["i-1"]["os"] == "Windows" and got["i-2"]["os"] == "Linux/UNIX"
    assert not errors


def test_page_extract_rule_shows_what_we_know_and_splits_by_destination(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL, names=sg_review.parse_names(demo_sg.NAMES))
    assert data["hosts"]["by_ip"]["10.20.2.12"] == "eni-0app2"
    page = tmp_path / "p.html"
    sg_review.write_page(data, str(page))
    html = page.read_text(encoding="utf-8")
    for needle in ("What we know", "data-xr-split", "destination IP address", "Copy this rule's command",
                   "Propose this one in the console", "Already let in", "Already allowed by", "Your interface"):
        assert needle in html, needle


def test_a_year_read_offers_a_year_a_bar_a_week_but_opens_on_six_months():
    doc = demo_sg.build_doc(ACCT, time.time(), 365)
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL)
    assert list(data["ranges"]) == ["24h", "1w", "1m", "3m", "6m", "1y"] and data["default"] == "6m"
    year = data["ranges"]["1y"]
    assert year["step"] == 7 * sg_review.DAY and 52 <= len(year["bins"]) <= 54
    assert 365 in sg_review.READ_DAYS


def test_page_has_a_time_window_dropdown_on_each_timeline(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    page = tmp_path / "p.html"
    sg_review.write_page(sg_review.page_data(doc, "", demo_sg.INTERNAL), str(page))
    html = page.read_text(encoding="utf-8")
    assert html.count('class="range-sel"') == 8 and 'id="range"' in html and '"1y": "Last year"' in html


def test_covered_is_the_share_of_each_bin_read():
    D = sg_review.DAY
    chunks = [{"s": 2 * D, "e": 3 * D}, {"s": 3 * D, "e": 3 * D + D // 2}, {"s": 5 * D, "e": 6 * D}]
    assert sg_review._covered(chunks, [0, D, 2 * D, 3 * D, 4 * D, 5 * D], D, 6 * D) == [0, 0, 1.0, 0.5, 0, 1.0]


def test_every_window_is_built_and_one_longer_than_the_read_says_where_there_is_no_data(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    data = sg_review.page_data(doc, "", demo_sg.INTERNAL)
    assert list(data["ranges"]) == list(sg_review.RANGES) and data["default"] == "1w"
    year = data["ranges"]["1y"]["covered"]
    assert year[0] == 0 and year[-1] == 1.0 and sum(1 for v in year if v > 0) <= 3
    assert all(v == 1.0 for v in data["ranges"]["24h"]["covered"])
    page = tmp_path / "p.html"
    sg_review.write_page(data, str(page))
    html = page.read_text(encoding="utf-8")
    assert html.count('class="range-sel"') == 8 and html.count('class="gap-note small"') >= 5
    assert "No data before" in html and "not read, not quiet" in html and "unreadShade" in html


# ------------------------------------------------------------------------------------- networks, accounts, PrivateLink
def test_every_account_read_names_its_vpcs_in_the_others_reviews():
    other = demo_sg.build_doc("111122223333", time.time(), 1)
    other.update(mode="live", name="payments-prod")
    other["regions"][demo_sg.REGION]["snapshot"]["vpcs"] = [{"id": "vpc-0pay", "name": "main",
                                                              "cidrs": ["10.40.0.0/16"], "cidrs6": []}]  # fmt: skip
    sg_review.save(other)
    assert sg_review.vpc_index()["111122223333"]["name"] == "payments-prod"
    doc = demo_sg.build_doc(ACCT, time.time(), 1)
    doc["mode"] = "live"
    lab = sg_review.Labeller(doc)
    got = lab("10.40.3.4")
    assert (got["cat"], got["name"], got["range"], got["account"]) == (
        "internal", "payments-prod (111122223333), main", "10.40.0.0/16", "111122223333")
    assert sg_review.Labeller(doc, internal="10.40.0.0/16 Payments")("10.40.3.4")["name"] == "Payments"  # named wins


def test_a_source_that_is_not_an_address_still_gets_a_network():
    # a "-" in a flow log's source broke every report of an account (KeyError 'net' in the network series)
    lab = sg_review.Labeller(demo_sg.build_doc(ACCT, time.time(), 1))
    got = lab("-")
    assert (got["cat"], got["group"], got["net"]) == ("internet", "internet", "internet|-")
    assert sg_review._net_series({"-": {"bins": [0]}}, lab, 1)[0]["sources"] == 1


def test_networks_list_each_source_network_with_its_cidr_blocks():
    doc = demo_sg.build_doc(ACCT, time.time(), 30)
    rep = sg_review.build(doc, "1m", "", "", sg_review.parse_names(demo_sg.NAMES))
    nets = {n["name"]: n for n in rep["networks"]}
    assert nets["payments-prod (111122223333), main"]["blocks"] == ["10.40.0.0/16"]
    assert nets["Behind VPN Johannesburg DC"]["cat"] == "datacentre" and "10.200.0.0/16" in nets["Behind VPN Johannesburg DC"]["blocks"]
    sf = nets["Salesforce"]
    assert sf["cat"] == "saas" and sf["in"] == 3 and sf["ports_in"] == ["tcp 443"]
    assert all("-" not in b for n in rep["networks"] for b in n["blocks"])  # announced ranges as CIDR blocks
    lam = next(n for n in rep["networks"] if n["service"] == "EC2" and n["region"] == "af-south-1")
    assert "Lambda" in lam["name"] and lam["in"] == 24
    assert [n["cat"] for n in rep["networks"]] == sorted((n["cat"] for n in rep["networks"]), key=sg_review.CATS.index)
    assert sg_review._cidrs_of("165.225.0.0-165.225.13.255") == ["165.225.0.0/21", "165.225.8.0/22", "165.225.12.0/23"]


def test_privatelink_inventory_lists_every_service_and_endpoint_with_its_traffic():
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    inv = sg_review.build(doc, "1w")["pl_inventory"]
    assert inv["read"] and [s["name"] for s in inv["services"]] == ["payments-api"]
    assert inv["services"][0]["principals"] == ["*"] and inv["services"][0]["nlbs"][0]["enforce"] == "off"
    ep = inv["endpoints"][0]
    assert ep["name"] == "secrets-manager" and ep["sources"] == 3 and ep["flows"] > 0 and ep["ports"] == ["tcp 443"]
    assert ep["networks"][0][0] == "This account, main"


def test_page_has_tabs_and_the_networks_table(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 7)
    data = sg_review.page_data(doc, "", "")
    assert data["accounts"] == {"111122223333": "payments-prod"}
    page = tmp_path / "p.html"
    sg_review.write_page(data, str(page))
    html = page.read_text(encoding="utf-8")
    for needle in ('data-tab="privatelink"', 'data-tab-of="posture"', 'id="networks"', 'id="plEndpoints"',
                   "Where traffic comes from", 'id="netQ"'):
        assert needle in html, needle


# ------------------------------------------------------------------------------------- 5.7.1 fixes
def _acc(acct, name, *vpcs):
    return {"account": acct, "name": name, "vpcs": [["eu-west-1", vid, vn, [c], []] for vid, vn, c in vpcs]}


def test_a_range_in_several_accounts_is_not_pinned_on_the_first_one_read():
    doc = demo_sg.build_doc(ACCT, time.time(), 1)
    lab = sg_review.Labeller(doc, accounts=[_acc("111111111111", "a", ("vpc-a", "default", "172.31.0.0/16")),
                                            _acc("222222222222", "b", ("vpc-b", "default", "172.31.0.0/16"),
                                                 ("vpc-c", "core", "10.9.0.0/16"))])  # fmt: skip
    shared = lab("172.31.5.5")
    assert shared["cat"] == "internal" and shared["account"] == ""
    assert shared["name"] == "One of 2 accounts (a (111111111111), b (222222222222))"
    assert shared["accounts"] == ["111111111111", "222222222222"]
    assert lab("10.9.1.1")["account"] == "222222222222"


def test_names_file_and_onprem_win_over_automatic_account_naming():
    doc = demo_sg.build_doc(ACCT, time.time(), 1)
    names = sg_review.parse_names([{"name": "Payments platform", "type": "internal", "ranges": ["10.40.0.0/16"]},
                                   {"name": "Zurich DC", "type": "datacentre", "ranges": ["10.41.0.0/16"]}])  # fmt: skip
    acc = [_acc("111111111111", "a", ("vpc-a", "main", "10.40.0.0/16"), ("vpc-z", "z", "10.41.0.0/16"),
                ("vpc-j", "j", "10.42.0.0/16"), ("vpc-q", "q", "10.43.0.0/16"))]  # fmt: skip
    lab = sg_review.Labeller(doc, "10.42.0.0/16 Joburg", "", names, accounts=acc)
    assert lab("10.40.1.1")["name"] == "Payments platform"
    assert (lab("10.41.1.1")["name"], lab("10.41.1.1")["cat"]) == ("Zurich DC", "datacentre")
    assert (lab("10.42.1.1")["name"], lab("10.42.1.1")["cat"]) == ("Joburg", "datacentre")
    assert lab("10.43.1.1")["name"] == "a (111111111111), q"


def test_forgetting_an_account_stops_it_naming_sources_and_stale_entries_are_dropped():
    other = demo_sg.build_doc("333344445555", time.time(), 1)
    other.update(mode="live", name="gone-soon")
    other["regions"][demo_sg.REGION]["snapshot"]["vpcs"] = [{"id": "vpc-0g", "name": "main",
                                                              "cidrs": ["10.77.0.0/16"], "cidrs6": []}]  # fmt: skip
    sg_review.save(other)
    doc = demo_sg.build_doc(ACCT, time.time(), 1)
    doc["mode"] = "live"
    assert sg_review.Labeller(doc)("10.77.1.1")["name"] == "gone-soon (333344445555), main"
    assert sg_review.forget("333344445555")
    assert "333344445555" not in sg_review.vpc_index()
    assert sg_review.Labeller(doc)("10.77.1.1")["name"] != "gone-soon (333344445555), main"
    idx = sg_review.vpc_index(build_missing=False)  # a read deleted by hand
    idx["999988887777"] = {"name": "deleted", "vpcs": []}
    sg_review._save_index(idx)
    assert "999988887777" not in sg_review.vpc_index()


def test_unattributed_sources_show_their_own_address_as_the_block():
    doc = demo_sg.build_doc(ACCT, time.time(), 30)
    rep = sg_review.build(doc, "1m", "", "", sg_review.parse_names(demo_sg.NAMES))
    unknown = next(n for n in rep["networks"] if n["name"] == "Unknown network")
    assert unknown["blocks"] and all(b.endswith(("/32", "/128")) for b in unknown["blocks"])
    assert all(n["blocks"] for n in rep["networks"])


def test_aws_catch_all_range_is_not_named_aws_aws():
    intel = ipintel.Intel([("52.95.0.0/20", "AMAZON", "us-east-2")], [], [])
    got = intel.label("52.95.1.1")
    assert got["kind"] == "aws" and "AWS AWS" not in got["name"] and got["name"] == "AWS (any AWS service), us-east-2"


def test_over_provisioning_is_attributed_by_source_type_and_network_over_time(tmp_path):
    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    rep = sg_review.build(doc, "3m", "", "", sg_review.parse_names(demo_sg.NAMES))
    se, nb = rep["series"], len(rep["bins"])
    total = [sum(se["over"][k][i] for k in sg_review.CATS) for i in range(nb)]
    assert [sum(n["data"][i] for n in se["over_by_net"]) for i in range(nb)] == total  # every address attributed once
    assert [sum(d[i] for d in se["over_by_group"].values()) for i in range(nb)] == total
    names = {n["name"]: n for n in se["over_by_net"]}
    for want in ("This account, main", "payments-prod (111122223333), main", "Behind VPN Johannesburg DC", "Salesforce"):
        assert want in names, want
    assert names["Behind VPN Johannesburg DC"]["cat"] == "datacentre"
    assert sum(1 for n in se["over_by_net"] if n["cat"] == "aws" and not n["key"].endswith("|*")) <= sg_review.OVER_NETS
    assert all("networks networks" not in n["name"] for n in se["over_by_net"])
    page = tmp_path / "p.html"
    pd = sg_review.page_data(doc, "", "")
    assert pd["port_services"]["tcp 5432"] == ["database", "PostgreSQL, Aurora PostgreSQL"]
    sg_review.write_page(pd, str(page))
    text = page.read_text(encoding="utf-8")
    assert 'id="overBy"' in text and 'id="overScale"' in text and 'overScale: "stack"' in text
    assert "port-look" in text and "Look up" in text
    # refused timeline: counter, zoom, high-risk line; Extract rule holds back high-risk and external sources
    for needle in ('id="refusedCount"', 'id="refusedZoom"', "data-zoom-out", "High risk: scanning ports",
                   "add high risk", "data-xr-confirm", "data-xr-bulk", "xr-steps", "exceptions approved"):
        assert needle in text, needle


def test_port_lookup_catalogue_uses_table_labels():
    """The page's port lookup is keyed by the same labels the networks table shows ("tcp 5432")."""
    cat = {sg_review._port_label(p, n): [c, s] for (p, n), (c, s) in sg_review.PORT_SERVICES.items()}
    assert cat["tcp 5432"] == ["database", "PostgreSQL, Aurora PostgreSQL"]
    assert cat["tcp 445"][0] == "windows" and cat["udp 53"][1] == "DNS" and cat["tcp 443"][1] == "HTTPS"


def test_asset_rag_thresholds():
    assert sg_review.asset_rag(0) == "green" and sg_review.asset_rag(sg_review.RAG_GREEN_MAX) == "green"
    assert sg_review.asset_rag(sg_review.RAG_GREEN_MAX + 1) == "amber"
    assert sg_review.asset_rag(sg_review.RAG_AMBER_MAX) == "amber" and sg_review.asset_rag(sg_review.RAG_AMBER_MAX + 1) == "red"
    assert sg_review.asset_rag(0, open_risky=True) == "red"


def test_a_read_timeout_is_retried_like_throttling():
    from botocore.exceptions import ReadTimeoutError

    calls, waits = [], []

    def fn():
        calls.append(1)
        if len(calls) < 3:
            raise ReadTimeoutError(endpoint_url="https://logs.af-south-1.amazonaws.com/")
        return "ok"

    assert sg_review.with_backoff(fn, sleep=waits.append) == "ok" and len(waits) == 2


def test_a_slice_out_of_reach_is_recorded_failed_and_the_rest_of_the_account_is_still_read():
    from botocore.exceptions import ReadTimeoutError

    start = 1_790_000_000 // 3600 * 3600
    qs = [{"format": None, "groups": ["g"]}]
    good = _FakeLogs()

    class Dead:
        def start_query(self, **_k):
            raise ReadTimeoutError(endpoint_url="https://logs.af-south-1.amazonaws.com/")

    class Sess:
        def client(self, _svc, region_name=None, **_k):
            return Dead() if region_name == "af-south-1" else good

    doc = sg_review.new_doc("111122223333", "")
    doc["regions"] = {"eu-west-1": {"query_sets": qs}, "af-south-1": {"query_sets": qs}}
    orig, slept = sg_review.save, sg_review.time.sleep
    sg_review.save, sg_review.time.sleep = (lambda d: None), (lambda s: None)
    try:
        sg_review.run_read(Sess(), doc, [("af-south-1", start, start + 3600, qs, []),
                                         ("eu-west-1", start, start + 3600, qs, [])], 1, start + 7200)  # fmt: skip
    finally:
        sg_review.save, sg_review.time.sleep = orig, slept
    st = {c["r"]: c["st"] for c in doc["chunks"]}
    assert st == {"af-south-1": "failed", "eu-west-1": "ok"}
    assert "ReadTimeoutError" in next(c["err"] for c in doc["chunks"] if c["r"] == "af-south-1")


class _PartlyFailingLogs(_FakeLogs):
    """Logs Insights where the queries of log group "bad", and the outbound query of log group ``bad_outbound``,
    end with ``status``. Every other query also returns a refused internet source and a reset connection."""

    def __init__(self, status="Failed", bad_outbound=None):
        super().__init__()
        self.status, self.bad_outbound, self.results = status, bad_outbound, 0

    def get_query_results(self, queryId):
        self.results += 1
        kw = self.q[queryId]
        outbound = kw["queryString"] == sg_review.egress_query(_OUT_FMT, [])
        if self.status and (kw["logGroupIdentifiers"] == ["bad"] or (outbound and kw["logGroupIdentifiers"] == [self.bad_outbound])):
            return {"status": self.status, "statistics": {"bytesScanned": 1000.0}, "results": []}
        res = super().get_query_results(queryId)
        cells = {"src": "198.51.100.7", "dst": "10.0.1.1", "eni": "eni-1", "proto": "6", "dport": "22", "port": "22",
                 "action": "REJECT", "flows": "5", "resets": "0"}  # fmt: skip
        reset = {**cells, "src": "10.0.0.9", "action": "ACCEPT", "resets": "2"}
        res["results"] = res["results"] + [[{"field": k, "value": v} for k, v in r.items()] for r in (cells, reset)]
        return res


_HOUR0 = 1_790_000_000 // 3600 * 3600
_GOOD_SET, _BAD_SET = {"format": None, "groups": ["g"]}, {"format": None, "groups": ["bad"]}
# a format with the flow direction, which the outbound query needs
_OUT_FMT = ("${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${action} ${flow-direction} "
            "${tcp-flags}")
_OUT_SET = {"format": _OUT_FMT, "groups": ["g"]}


@pytest.mark.parametrize("status", ["Failed", "Timeout", "Unknown", "Cancelled"])
def test_a_slice_with_one_failed_query_is_failed_and_keeps_no_rows(status):
    """Two flow-log formats in a region: the second format's query fails, the first returned rows. Saved as read,
    those hours were never asked for again and what the failed query would have returned looked like no traffic."""
    logs = _PartlyFailingLogs(status)
    (c,) = sg_review.read_chunk(logs, "eu-west-1", _HOUR0, _HOUR0 + 3600, [_OUT_SET, _BAD_SET], [])
    assert (c["st"], c["rows"], c["pub"], c["rst"], c["err"]) == ("failed", [], [], [], f"detail query {status}")
    (ok,) = sg_review.read_chunk(_PartlyFailingLogs(""), "eu-west-1", _HOUR0, _HOUR0 + 3600, [_OUT_SET, _BAD_SET], [])
    assert ok["st"] == "ok" and ok["rows"] and ok["pub"] and ok["rst"], "the same slice with every query working"
    assert c["b"] == 1000 * logs.results, "what its queries scanned is still counted"


def test_a_slice_whose_outbound_query_failed_is_failed_and_does_not_pass_as_read_with_no_outbound():
    qsets = [_OUT_SET, {**_OUT_SET, "groups": ["g2"]}]  # the first set's outbound query works, the second's fails
    logs = _PartlyFailingLogs(bad_outbound="g2")
    (c,) = sg_review.read_chunk(logs, "eu-west-1", _HOUR0, _HOUR0 + 3600, qsets, [], egress=True)
    assert (c["st"], c["rows"], c["egr"], c["err"]) == ("failed", [], [], "outbound query Failed")
    ok = _PartlyFailingLogs(status="", bad_outbound="g2")
    (c,) = sg_review.read_chunk(ok, "eu-west-1", _HOUR0, _HOUR0 + 3600, qsets, [], egress=True)
    assert c["st"] == "ok" and c["rows"] and c["egr"], "the same slice with the outbound query working"


def test_a_slice_too_busy_to_split_with_a_failed_query_is_failed_not_kept_as_its_busiest_rows():
    logs = _PartlyFailingLogs()
    logs.fits = 0  # every detail query fills the row limit
    hint = {"_whole": {"eu-west-1"}}
    (c,) = sg_review.read_chunk(logs, "eu-west-1", _HOUR0, _HOUR0 + 3600, [_GOOD_SET, _BAD_SET], [], hint=hint)
    assert c["st"] == "failed" and c["rows"] == [] and c["pc"] is False and "top" not in c
    (c,) = sg_review.read_chunk(logs, "eu-west-1", _HOUR0, _HOUR0 + 3600, [_GOOD_SET], [], hint=hint)
    assert c["st"] == "cut" and c["top"] == 1, "without the failing set it is kept, cut"


def test_after_a_failed_query_the_slices_other_queries_are_not_asked_for():
    logs = _PartlyFailingLogs()
    sg_review.read_chunk(logs, "eu-west-1", _HOUR0, _HOUR0 + 3600, [_BAD_SET, _GOOD_SET], [], egress=True)
    assert {kw["logGroupIdentifiers"][0] for kw in logs.q.values()} == {"bad"}, "the good set would be billed and thrown away"
    logs = _PartlyFailingLogs(bad_outbound="g2")
    sg_review.read_chunk(logs, "eu-west-1", _HOUR0, _HOUR0 + 3600, [{**_OUT_SET, "groups": ["g2"]}, _OUT_SET], [],
                         egress=True)  # fmt: skip
    assert {kw["logGroupIdentifiers"][0] for kw in logs.q.values()} == {"g2"}


def _run_read(logs, doc, qsets):
    class Sess:
        def client(self, *_a, **_k):
            return logs

    orig, slept = sg_review.save, sg_review.time.sleep
    sg_review.save, sg_review.time.sleep = (lambda d: None), (lambda s: None)
    try:
        return sg_review.run_read(Sess(), doc, [("eu-west-1", _HOUR0, _HOUR0 + 3600, qsets, [])], 1, _HOUR0 + 7200)
    finally:
        sg_review.save, sg_review.time.sleep = orig, slept


def test_a_failed_slice_is_replaced_by_the_next_read_of_its_hours_and_its_bytes_are_counted_once():
    """A set of queries that fails on every read leaves one failed slice with its reason, not one more per read;
    once it reads, nothing is left counted as failed."""
    logs = _PartlyFailingLogs()
    qsets = [_GOOD_SET, _BAD_SET]
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"query_sets": qsets}
    other = {"r": "eu-west-1", "s": _HOUR0 - 3600, "e": _HOUR0, "st": "failed", "b": 0, "rows": [], "pub": [],
             "pc": False, "err": "an hour not read this time"}  # fmt: skip
    after = {**other, "s": _HOUR0 + 3600, "e": _HOUR0 + 7200}  # the hours on either side are not these hours
    elsewhere = {**other, "r": "af-south-1", "s": _HOUR0, "e": _HOUR0 + 3600, "err": "another region"}
    doc["chunks"] = [other, after, elsewhere]

    state = _run_read(logs, doc, qsets)
    assert state["bytes"] == 1000 * logs.results, "a failed slice's bytes were added a second time"
    _run_read(logs, doc, qsets)
    mine = [c for c in doc["chunks"] if c not in (other, after, elsewhere)]
    assert [(c["st"], c["err"]) for c in mine] == [("failed", "detail query Failed")], "one failed slice, not one per read"
    assert (mine[0]["at"], mine[0]["n"]) == (_HOUR0 + 7200, 2), "a failed slice says when it was tried, and how often"
    assert [c for c in doc["chunks"] if c not in mine] == [other, after, elsewhere], "other hours and regions are kept"
    tried = logs.results
    assert (mine[0]["b"], mine[0]["bw"]) == (500 * tried, 500 * tried), "the second try's bytes, and the first's apart"
    est = sg_review.estimate(doc, "111122223333")
    assert est["spent_bytes"] == 1000 * tried
    paid = {**other, "b": 10**12, "bw": 10**12}  # in dollars too
    assert sg_review.estimate({**doc, "chunks": [paid]}, "111122223333")["spent"] == round(2000 * sg_review.INSIGHTS_PER_GB, 2)
    assert "detail query Failed" in sg_review.failed_why(doc)

    logs.status = ""  # the query set reads again
    _run_read(logs, doc, qsets)
    mine = [c for c in doc["chunks"] if c not in (other, after, elsewhere)]
    assert [c["st"] for c in mine] == ["ok"] and mine[0]["rows"] and "at" not in mine[0] and "n" not in mine[0]
    assert (mine[0]["b"], mine[0]["bw"]) == (1000 * (logs.results - tried), 1000 * tried)
    est = sg_review.estimate(doc, "111122223333")
    assert est["spent_bytes"] == 1000 * logs.results, "what the tries that failed scanned is still counted as spent"
    assert est["rate"] == mine[0]["b"] / 3600, "and is no part of what an hour costs to read"
    assert sg_review.failed_why(doc) == ["an hour not read this time", "another region"]


def test_every_piece_of_a_split_read_that_failed_counts_the_tries_before_it(monkeypatch):
    from botocore.exceptions import ClientError

    def piece(s, e):
        return {"r": "eu-west-1", "s": s, "e": e, "st": "failed", "b": 7, "rows": [], "pub": [], "pc": False,
                "err": "detail query Failed"}  # fmt: skip

    half, end, now = _HOUR0 + 1800, _HOUR0 + 3600, _HOUR0 + 7200
    doc = sg_review.new_doc("111122223333", "")
    doc["chunks"] = [{**piece(_HOUR0, half), "n": 2}, {**piece(half, end), "b": 10, "bw": 5, "n": 4, "at": 1}]
    monkeypatch.setattr(sg_review, "read_chunk", lambda *a, **k: [piece(_HOUR0, half), piece(half, end)])
    _run_read(None, doc, [])
    assert [(c["s"], c["n"], c["at"], c.get("bw")) for c in doc["chunks"]] == [
        (_HOUR0, 5, now, 22), (half, 5, now, None)], "both pieces are a fifth try, and the bytes before are kept once"

    doc["chunks"] = [piece(_HOUR0, end)]  # saved before tries were counted: it was tried once
    _run_read(None, doc, [])
    assert {c["n"] for c in doc["chunks"]} == {2}

    def refused(*a, **k):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}}, "StartQuery")

    monkeypatch.setattr(sg_review, "read_chunk", refused)
    _run_read(None, doc, [])
    assert [(c["n"], c["at"], c["bw"]) for c in doc["chunks"]] == [(3, now, 21)], (
        "a call AWS refused is a try too: the slice's earlier queries may have been billed")

    monkeypatch.setattr(sg_review, "read_chunk", lambda *a, **k: [])  # stopped before anything was read
    _run_read(None, doc, [])
    assert [c["n"] for c in doc["chunks"]] == [3], "a read that got nothing replaces nothing"


def test_a_failed_slice_prices_its_own_hours_and_never_makes_a_read_look_cheaper():
    """The rate prices the next read for watch's --max-cost. A failed slice's bytes over the hours that were read
    (as before) raised it for every read; its bytes over its own hours alone could hide a dear read."""
    ok = {"r": "eu-west-1", "s": 0, "e": 3600, "st": "ok", "b": 7200, "q1": 1, "rows": [], "pub": [], "pc": False, "err": ""}
    dear = {**ok, "s": 3600, "e": 7200, "st": "failed", "b": 36000, "err": "detail query Failed"}
    cheap, free = {**dear, "b": 36}, {**dear, "b": 0}

    def rate(*chunks):
        return sg_review.estimate({**sg_review.new_doc("111122223333", ""), "chunks": list(chunks)}, "111122223333")["rate"]

    assert rate(ok) == 2
    assert rate(ok, dear) == (7200 + 36000) / 7200, "its bytes with its own hours: the next try bills them again"
    assert rate(ok, cheap) == 2 and rate(ok, free) == 2, "never below what the slices that were read say"
    assert rate(dear) == 10 and rate(free) is None
    pieces = [{**ok, "s": m * 60, "e": m * 60 + 60, "b": 600} for m in range(60)]  # a busy hour read by the minute
    assert rate(*pieces) == 10
    assert rate(*pieces, cheap) == 10, "one failed hour that scanned little is not the long slice to price from"
    assert rate(*pieces, {**ok, "s": 3600, "e": 7200}) == 2, "a long slice that was read still is"
    assert rate(*pieces, {**ok, "s": 3600, "e": 5400, "b": 1800}) == 7, "under an hour of long slices is too little to go by"


def test_the_reasons_slices_failed_are_cut_to_three_and_say_how_many_more():
    chunk = {"r": "eu-west-1", "s": 0, "e": 3600, "b": 0, "rows": [], "pub": [], "pc": False}
    doc = {"chunks": [{**chunk, "st": "failed", "err": e} for e in "dcbaa"]
           + [{**chunk, "st": "failed", "err": ""}, {**chunk, "st": "ok", "err": "not a failed slice"}]}  # fmt: skip
    assert sg_review.failed_why(doc) == ["a", "b", "c", "and 1 more"]
    doc["chunks"] = doc["chunks"][1:]
    assert sg_review.failed_why(doc) == ["a", "b", "c"]


def test_a_read_with_a_failed_query_does_not_replace_an_earlier_cut_read_of_the_same_hours():
    qsets = [_GOOD_SET, _BAD_SET]
    old = {"r": "eu-west-1", "s": _HOUR0, "e": _HOUR0 + 3600, "st": "cut", "b": 5, "rows": [[1]], "pub": [],
           "pc": False, "err": ""}  # fmt: skip
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"query_sets": qsets}
    doc["chunks"] = [old]
    assert sg_review.coarse_cut(old)
    _run_read(_PartlyFailingLogs(), doc, qsets)
    assert [c["st"] for c in doc["chunks"]] == ["cut", "failed"] and doc["chunks"][0] is old


def test_replies_are_folded_in_the_query_with_tcp_flags():
    fmt = "${account-id} ${interface-id} ${pkt-srcaddr} ${srcport} ${pkt-dstaddr} ${dstport} ${tcp-flags} ${protocol} ${packets} ${bytes} ${action} ${flow-direction} ${start} ${end}"
    port = sg_review.reply_port(sg_review.fields_of(fmt))
    assert "floor(f_tcp_flags / 16) % 2" in port and "(1 - floor(f_tcp_flags / 2) % 2)" in port

    def value(srcport, dstport, flags):  # the expression, evaluated as Logs Insights would
        expr = port.replace("f_srcport", str(srcport)).replace("f_dstport", str(dstport)).replace("f_tcp_flags", str(flags))
        return int(eval(expr, {"least": min, "greatest": max, "abs": abs, "floor": lambda x: int(x // 1)}))  # noqa: S307

    assert value(32163, 26085, 19) == 32768, "a NodePort's SYN-ACK to a client's random port is a reply"
    assert value(32163, 9247, 0) == 9247 and value(32163, 40000, 0) == 32768
    assert value(40000, 9092, 3) == 9092 and value(1500, 9092, 2) == 9092, "a SYN to a service port is kept"
    assert value(443, 123, 0) == 123 and value(55000, 443, 0) == 443, "ports under 1024 are never folded"
    assert value(40000, 50000, 2) == 32768, "from EPHEMERAL up is folded as before"
    assert value(9092, 7942, 0) == 32768 and value(9098, 1054, 1) == 32768, "a Kafka broker answering a client"
    assert value(9092, 7942, 2) == 7942 and value(9099, 7942, 0) == 7942, "a SYN, or not a Kafka port: kept"


def test_reads_saved_before_replies_were_folded_are_folded_once():
    doc = sg_review.new_doc("111122223333", "")
    assert doc["replies_folded"] == 1
    del doc["replies_folded"]
    doc["regions"]["eu-west-1"] = {"slice": 60}
    rows = [["100.64.0.1", "10.0.0.5", "eni-1", "6", p, "ACCEPT", 1] for p in range(2000, 2030)]
    rows += [["100.64.0.1", "10.0.0.5", "eni-1", "6", 8080, "ACCEPT", 4], ["10.0.0.9", "10.0.0.5", "eni-1", "6", 5432, "ACCEPT", 2],
             ["10.0.0.9", "10.0.0.5", "eni-1", "6", 2001, "ACCEPT", 1]]  # fmt: skip
    doc["chunks"] = [{"r": "eu-west-1", "s": 0, "e": 60, "st": "ok", "rows": rows, "k": 7}]
    assert sg_review.fold_replies(doc) == 30
    got = sorted(tuple(r) for r in doc["chunks"][0]["rows"])
    assert ("100.64.0.1", "10.0.0.5", "eni-1", "6", 32768, "ACCEPT", 34) in got
    assert ("100.64.0.1", "10.0.0.5", "eni-1", "6", 8080, "ACCEPT", 4) not in got, "8080 is one of its many ports"
    assert ("10.0.0.9", "10.0.0.5", "eni-1", "6", 2001, "ACCEPT", 1) in got, "a source with few ports keeps them"
    assert "k" not in doc["chunks"][0] and "slice" not in doc["regions"]["eu-west-1"]
    assert sg_review.fold_replies(doc) == 0


@pytest.mark.parametrize("one", [True, False], ids=["one hour cut", "every hour cut"])
def test_no_rule_is_removed_or_narrowed_on_hours_cut_at_the_row_limit(one):
    """A source in the missing rows is not seen, which is not the same as not there: a rule in use would be called
    unused. (From 2026-11-25 such rules were narrowed and marked; the limit was 10,000 rows then, not 100,000.)"""
    import sg_remediate

    def verdicts(cut, wide=False):
        doc = demo_sg.build_doc(ACCT, time.time(), 90)
        for g in doc["regions"][demo_sg.REGION]["snapshot"]["groups"].values():
            for rule in g["rules"]:
                if wide and rule["proto"] == "6":
                    rule["from"], rule["to"] = 0, 65535
        for c in doc["chunks"][-1:] if one else doc["chunks"]:
            c["st"] = "cut" if cut else c["st"]
        return [(r, sg_remediate.plan_rule(r)) for r in sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["rules"]]

    for wide in (False, True):  # with every TCP port open, a rule whose sources are all in use is narrowed by port
        full, cut = verdicts(False, wide), verdicts(True, wide)
        assert {"tighten", "remove", *(["ports"] if wide else [])} <= {p["action"] for _r, p in full}
        assert {p["action"] for _r, p in cut} == {"wait", "open", "keep"}
        assert sorted(r["status"] for r, _p in cut).count("incomplete") == sum(r["status"] in ("tighten", "unused") for r, _p in full)
        assert all(r["cut"] and "cut at the row limit" in r["note"] for r, p in cut if p["action"] in ("wait", "keep"))
        assert not any(r.get("suggest") for r, _p in cut)


def test_cut_hours_change_nothing_in_another_region():
    def verdicts():
        rep = sg_review.build(doc, "3m", "", demo_sg.INTERNAL)
        return [(r["group"], r["status"]) for r in rep["rules"]], [p["reason"] for p in rep["posture"]]

    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    for c in doc["chunks"]:
        c["rows"] = []
    before = verdicts()
    doc["chunks"].append({**doc["chunks"][-1], "r": "us-east-1", "st": "cut", "rows": []})
    assert verdicts() == before
    assert "cut_hours" not in sg_review.approved(doc, demo_sg.REGION)["flow_log_check"]


def test_no_text_says_that_nothing_uses_a_rule_on_cut_hours():
    """Beside a rule left Incomplete, View details and the exposure findings still said it could go."""
    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    said = []
    for cut in (False, True):
        for c in doc["chunks"]:
            c["rows"], c["st"] = [], "cut" if cut else c["st"]
        rep = sg_review.build(doc, "3m", "", demo_sg.INTERNAL)
        gid = next(r["group"] for r in rep["rules"] if r["status"] == ("incomplete" if cut else "unused"))
        lo, hi = min(c["s"] for c in doc["chunks"]), max(c["e"] for c in doc["chunks"])
        said.append((" ".join(sg_review.group_detail(doc, demo_sg.REGION, gid, [], lo, hi)["hints"]), " ".join(p["reason"] for p in rep["posture"])))
    (details, found), (details_cut, found_cut) = said
    assert "the rules can be removed" in details and "nothing would notice it closing" in found
    assert "can be removed" not in details_cut and "row limit" in details_cut
    assert "nothing would notice" not in found_cut and "row limit" in found_cut


def test_a_source_not_seen_for_two_weeks_is_not_called_gone_on_cut_hours():
    import sg_remediate

    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    lo, hi = min(c["s"] for c in doc["chunks"]), max(c["e"] for c in doc["chunks"])
    for c in doc["chunks"]:
        c["rows"] = c["rows"] if c["e"] < hi - 20 * 86400 else []
    rules = [sg_remediate.plan_rule(r) for r in sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["rules"]]
    for cut in (False, True):
        doc["chunks"][-1]["st"] = "cut" if cut else "ok"
        hints = [h for gid in {r["group"] for r in rules}
                 for h in sg_review.group_detail(doc, demo_sg.REGION, gid, [r for r in rules if r["group"] == gid], lo, hi)["hints"]]  # fmt: skip
        assert any("narrower still" in h for h in hints) is not cut and any("used this group's rules" in h for h in hints)


def test_plan_does_not_take_an_approved_list_with_cut_hours():
    """`plan` revokes what the list does not hold: the sources in the missing rows would be cut off."""
    import sg_assets
    import sg_tightener

    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    assert "cut_hours" not in sg_review.approved(doc, demo_sg.REGION)["flow_log_check"]
    doc["chunks"][-1]["st"] = "cut"
    listed = sg_review.approved(doc, demo_sg.REGION)
    assert listed["flow_log_check"]["cut_hours"] > 0 and any("cut at the row limit" in w for w in listed["flow_log_check"]["warnings"])
    with pytest.raises(SystemExit, match="row limit.*--no-coverage-check"):
        sg_tightener.plan_from_approved(listed, demo_sg.REGION)
    with pytest.raises(sg_assets.AssetError, match="row limit"):
        sg_assets.plan_asset(None, ACCT, demo_sg.REGION, listed, eni="eni-1")


def _no_answer(doc, *at, st="failed"):
    """The demo read with these slices failed, counted from the oldest (or, without ``st``, never asked for)."""
    chunks = sorted(doc["chunks"], key=lambda c: c["s"])
    bad = [chunks[i] for i in at]
    doc["chunks"] = [{**c, "st": "failed", "err": "Timeout", "rows": [], "pub": []} if c in bad else c for c in chunks if st or c not in bad]
    return sum(c["e"] - c["s"] for c in bad) / 3600


def _statuses(doc):
    return {(r["group"], r["source"], r["ports"]): r for r in sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["rules"]}


def test_no_rule_is_removed_or_narrowed_while_hours_failed_to_read():
    """A rule used only in those hours was "Unused", and Remediate removed it: "No connection matched this rule in 90
    days", a third of which was never seen."""
    import sg_remediate

    now = time.time()
    full, doc = demo_sg.build_doc(ACCT, now, 90), demo_sg.build_doc(ACCT, now, 90)
    _no_answer(doc, *range(20, 50))
    before, after = _statuses(full), _statuses(doc)
    assert {"tighten", "unused"} <= {r["status"] for r in before.values()}
    assert not {"tighten", "unused"} & {r["status"] for r in after.values()} and any(r["v6"] for r in before.values())
    assert {sg_remediate.plan_rule(r)["action"] for r in after.values()} <= {"wait", "open", "keep"}
    held = [r for r in after.values() if r["status"] == "incomplete"]
    assert held and all("failed to read" in r["note"] and "row limit" not in r["note"] and r["days"] <= 61 for r in held)
    region = sg_review.build(doc, "3m", "", demo_sg.INTERNAL)
    assert region["summary"]["cut"] == [] and region["summary"]["failed"] == 30, "not cut at the row limit"
    fit = [sg_review.build(d, "3m", "", demo_sg.INTERNAL)["fit"]["rules"] for d in (full, doc)]
    assert fit[0] and not fit[1], "the review page's Tighten panel"
    doc["chunks"][60]["st"] = "cut"
    assert all("failed to read" in r["note"] and "row limit" in r["note"] for r in _statuses(doc).values() if r["status"] == "incomplete")


@pytest.mark.parametrize("why", ["the oldest", "the newest", "held by an older slice", "another region"])
def test_failed_hours_that_no_text_counts_hold_back_no_rule(why):
    """What was not reached at either end is not in the days a rule is said to be unused, as if it was not asked for."""
    now = time.time()
    doc = demo_sg.build_doc(ACCT, now, 90)
    if why in ("the oldest", "the newest"):
        _no_answer(doc, *([0, 1] if why == "the oldest" else [-1, -2]))
    else:
        c = sorted(doc["chunks"], key=lambda c: c["s"])[30]
        doc["chunks"].append({**c, "st": "failed", "rows": [], "pub": [], "r": "us-east-1" if why == "another region" else c["r"],
                              "s": c["s"] + 3600, "e": c["s"] + 7200})
    assert {r["status"] for r in _statuses(doc).values()} >= {"tighten", "unused"}
    assert "failed_hours" not in sg_review.approved(doc, demo_sg.REGION)["flow_log_check"]


def test_a_region_is_held_back_by_its_own_failed_hours_only():
    def at(region, st, *days):
        return [{"r": region, "s": d * 86400, "e": (d + 1) * 86400, "st": st} for d in days]

    read = at("eu-west-1", "ok", 0, 1, 4, 5) + at("us-east-1", "ok", 0, 5)
    assert sg_review.missing_why(read) == {}, "hours that no read asked for"
    why = {"us-east-1": "48.0 hours failed to read, the first on 3 Jan"}
    apart = at("eu-west-1", "ok", 0, 2, 4, 6) + at("eu-west-1", "failed", 5, 3)
    assert sg_review.missing_why(apart) == {"eu-west-1": "48.0 hours failed to read, the first on 4 Jan"}
    assert sg_review.missing_why(read + at("us-east-1", "failed", 2, 3)) == why
    assert sg_review.missing_why(read + at("us-east-1", "failed", 2, 3) + at("eu-west-1", "ok", 2, 3)) == why


def test_failed_hours_are_those_between_hours_read_whatever_slices_say_so():
    """Against a count hour by hour, on slices that overlap, repeat and lie across the first and the last hour read."""
    import random

    rnd = random.Random(124)
    seen = set()
    for _ in range(400):
        chunks = [{"r": "eu-west-1", "s": s * 3600, "e": (s + rnd.randint(1, 6)) * 3600, "st": rnd.choice(["ok", "cut", "failed", "failed", "gone"])}
                  for s in (rnd.randrange(24) for _ in range(rnd.randint(0, 8)))]
        chunks = [{**c, "st": "ok", "gone": 1} if c["st"] == "gone" else c for c in chunks]
        hours = {st: {h for c in chunks if (c["st"] == "failed") == st and not c.get("gone") for h in range(c["s"] // 3600, c["e"] // 3600)} for st in (True, False)}
        held = hours[False]
        want = {h for h in hours[True] - held if held and min(held) < h < max(held)}
        assert sg_review.failed_hours(chunks, "eu-west-1") == len(want)
        seen.add(len(want))
    assert len(seen) > 5


def test_the_details_of_a_group_do_not_speak_of_another_regions_hours():
    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    doc["chunks"] = [{**c, "rows": [], "r": r, "st": "failed" if r == "us-east-1" and i == 40 else c["st"]}
                     for r in (demo_sg.REGION, "us-east-1") for i, c in enumerate(sorted(doc["chunks"], key=lambda c: c["s"]))]
    gid = next(r["group"] for r in sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["rules"] if r["status"] == "unused")
    lo, hi = min(c["s"] for c in doc["chunks"]), max(c["e"] for c in doc["chunks"])
    got = sg_review.group_detail(doc, demo_sg.REGION, gid, [], lo, hi)
    assert not got["cut"] and "can be removed" in " ".join(got["hints"])


def test_hours_past_the_logs_retention_are_not_days_without_a_connection():
    """A log group that keeps 30 days answers a read of 90 with 60 empty ones: "unused in 90 days"."""
    import sg_remediate

    now = time.time()
    doc = demo_sg.build_doc(ACCT, now, 90)
    for c in doc["chunks"]:
        if c["e"] < now - 30 * 86400:
            c.update(gone=1, rows=[], pub=[])
    rep = sg_review.build(doc, "3m", "", demo_sg.INTERNAL)
    unused = [r for r in rep["rules"] if r["status"] == "unused"]
    assert rep["regions"][demo_sg.REGION]["first"] > now - 32 * 86400, "the first hour read"
    assert unused and all(29 < r["days"] < 32 for r in unused) and 29 < rep["summary"]["history_days"] < 32
    assert 29 < sg_remediate.window(doc, 90)[1] < 32 and sg_review.approved(doc, demo_sg.REGION)["days"] in (30, 31)
    for c in doc["chunks"]:
        c.update(gone=1, rows=[], pub=[])
    got = [r for r in _statuses(doc).values() if r["status"] != "open"]
    assert {r["status"] for r in got} == {"watch"} and all("Nothing was read" in r["note"] for r in got), "nothing is unused"
    assert not sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["fit"]["rules"]
    assert sg_remediate.window(doc, 90)[1] == 0


def test_days_before_a_flow_log_existed_are_not_days_without_a_connection():
    now = time.time()
    doc = demo_sg.build_doc(ACCT, now, 90)
    for f in doc["regions"][demo_sg.REGION]["snapshot"]["flow_logs"]:
        f["created"] = now - 10 * 86400
    before = _statuses(doc)
    unused = {k for k, r in before.items() if r["status"] == "unused"}
    assert unused and all(9 < before[k]["days"] < 11 for k in unused)
    for f in doc["regions"][demo_sg.REGION]["snapshot"]["flow_logs"]:  # made again a moment ago: what was seen before is still read
        f["created"] = now + 60
    after = _statuses(doc)
    assert {after[k]["status"] for k in unused} == {"watch"}, "unused in 0 days"
    fit = {(r["group"], r["source"], r["ports"]) for r in sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["fit"]["rules"]}
    assert fit and not fit & unused, "nor offered in the Tighten panel"
    assert {k: r["status"] for k, r in before.items() if k not in unused} == {k: r["status"] for k, r in after.items() if k not in unused}


@pytest.mark.parametrize("how", ["failed", "gone", "never asked"])
def test_a_region_where_nothing_was_read_gives_no_list_and_no_advice(how, tmp_path, monkeypatch):
    """The list was empty, without a word, and `plan` took it: every rule of the region was to be revoked."""
    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    lo, hi = min(c["s"] for c in doc["chunks"]), max(c["e"] for c in doc["chunks"])
    gid = next(iter(_statuses(doc)))[0]
    assert demo_sg.REGION in sg_review.page_data(doc)["approved"]
    if how == "never asked":
        doc["chunks"] = [{**c, "r": "us-east-1"} for c in doc["chunks"]]
    for c in doc["chunks"]:
        c.update({"rows": [], "pub": []}, **{"failed": {"st": "failed"}, "gone": {"gone": 1}}.get(how, {}))
    data = sg_review.page_data(doc)
    assert demo_sg.REGION not in data["approved"]
    monkeypatch.setattr(sg_review, "load", lambda account: doc)
    with pytest.raises(SystemExit, match="nothing was read"):
        sg_review.main(["approved", "--account", ACCT, "--region", demo_sg.REGION, "--out", str(tmp_path / "a.json")])
    assert not (tmp_path / "a.json").exists()
    hints = " ".join(sg_review.group_detail(doc, demo_sg.REGION, gid, [], lo, hi)["hints"])
    found = " ".join(p["reason"] for p in sg_review.posture_findings(doc))
    assert "can be removed" not in hints and "nothing would notice" not in found and "no hour of its flow logs was read" in found


def test_days_never_read_are_not_days_without_a_connection():
    """Read for a week in spring and a week in summer, it was unused "in 90 days"."""
    import sg_remediate

    noon = 1798372800  # 2026-12-27. For an hour each day 60.54 days were read: the note says 61, and r["days"], 60.5, rounds to 60
    doc = demo_sg.build_doc(ACCT, noon, 90)
    _no_answer(doc, *range(20, 50), st="")
    unused = [r for r in _statuses(doc).values() if r["status"] == "unused"]
    assert unused and all(59 < r["days"] < 62 and r["note"] == f"No connection matched this rule in {r['days']:.0f} days" for r in unused)
    kept, days = sg_remediate.window(doc, 90)
    assert len(kept["chunks"]) > 30 and 58 < days < 62
    assert 59 < sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["summary"]["history_days"] < 62
    assert sg_review.approved(doc, demo_sg.REGION)["days"] in (60, 61)


def test_no_text_says_that_nothing_uses_a_rule_while_hours_failed_to_read():
    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    _no_answer(doc, 40)
    for c in doc["chunks"]:
        c["rows"] = []
    rep = sg_review.build(doc, "3m", "", demo_sg.INTERNAL)
    gid = next(r["group"] for r in rep["rules"] if r["status"] == "incomplete")
    lo, hi = min(c["s"] for c in doc["chunks"]), max(c["e"] for c in doc["chunks"])
    details = " ".join(sg_review.group_detail(doc, demo_sg.REGION, gid, [], lo, hi)["hints"])
    found = " ".join(p["reason"] for p in rep["posture"])
    assert "can be removed" not in details and "failed to read" in details
    assert "nothing would notice" not in found and "failed to read" in found


def test_plan_does_not_take_an_approved_list_with_failed_hours():
    import sg_assets
    import sg_tightener

    doc = demo_sg.build_doc(ACCT, time.time(), 90)
    hours = _no_answer(doc, 40, 41)
    listed = sg_review.approved(doc, demo_sg.REGION)
    assert listed["flow_log_check"]["failed_hours"] == hours == 48 and any("48.0 hours failed to read" in w for w in listed["flow_log_check"]["warnings"])
    with pytest.raises(SystemExit, match="48.0 hours.*failed to read.*--no-coverage-check"):
        sg_tightener.plan_from_approved(listed, demo_sg.REGION)
    with pytest.raises(sg_assets.AssetError, match="failed to read"):
        sg_assets.plan_asset(None, ACCT, demo_sg.REGION, listed, eni="eni-1")


def test_a_failed_hour_on_the_windows_edge_holds_back_the_window():
    """The older slice, cut, lies across the start of the window and is left out of it with its mark; the hours read again
    are in it, and one of those failed."""
    import sg_remediate

    noon = 1798372800  # 2026-12-27. Late in a day the hour that failed is the first of the window, or before it, and holds nothing back
    doc = demo_sg.build_doc(ACCT, noon, 90)
    end = max(c["e"] for c in doc["chunks"])
    old = next(c for c in doc["chunks"] if c["s"] < end - 30 * 86400 < c["e"])
    old["st"], bad = "cut", old["e"] - 7200
    doc["chunks"] += [{**old, "s": s, "e": s + 3600, "rows": [], "pub": [], "st": "failed" if s == bad else "ok"} for s in range(old["s"], old["e"], 3600)]
    w, _days = sg_remediate.window(doc, 30)
    assert old not in w["chunks"]
    assert not {"tighten", "unused"} & {r["status"] for r in sg_review.build(w, "24h", "", demo_sg.INTERNAL)["rules"]}


def test_open_to_everyone_narrows_except_on_a_public_load_balancers_web_ports(report):
    """Owner, 2026-11-25: 0.0.0.0/0 narrows to the sources seen, like any public range, except on an internet-facing
    load balancer's 80/443, whose users cannot be listed (a VPC endpoint's group was left open)."""
    _, rep = report
    by = {(r["gname"], r["source"]): r for r in rep["rules"]}
    assert by[("public-alb", "0.0.0.0/0")]["status"] == "open"
    rdp = by[("legacy-admin", "0.0.0.0/0")]
    assert rdp["status"] in ("tighten", "unused") and "0.0.0.0/0" not in rdp["suggest"]
    assert sg_review.serves_web({"proto": "6", "from": 443, "to": 443}) and sg_review.serves_web({"proto": "-1"})
    assert not sg_review.serves_web({"proto": "6", "from": 22, "to": 22})
    snap = {"enis": {"e1": {"kind": "load balancer", "public": ""}, "e2": {"kind": "load balancer", "public": "1.2.3.4"}}}
    assert not sg_review.public_lb({"enis": ["e1"]}, snap)  # an internal load balancer
    assert sg_review.public_lb({"enis": ["e1", "e2"]}, snap)


def test_needed_against_permitted_follows_what_remediate_leaves():
    """Owner, 2026-11-25: the Risk overview shows IP addresses needed (estimate) against permitted."""
    rules = [{"allowed": 16777216, "status": "tighten", "suggest_size": 4},
             {"allowed": 65536, "status": "unused"},
             {"allowed": 256, "status": "used"},
             {"allowed": 4294967296, "status": "open"}]
    assert sg_review.permitted_ips(rules) == 16777216 + 65536 + 256 + 4294967296
    assert sg_review.needed_ips(rules) == 4 + 256 + 4294967296


def test_the_macro_row_carries_needed_and_permitted(report):
    _, rep = report
    row = sg_review.macro_row(ACCT, "demo", rep)
    assert 0 < row["needed"] < row["permitted"]


def test_a_running_query_is_watched_without_downloading_its_partial_results(monkeypatch):
    monkeypatch.setattr(sg_review.time, "sleep", lambda s: None)
    looks = {"describe": 0, "results": 0}

    class Logs:
        def start_query(self, **_):
            return {"queryId": "q1"}

        def describe_queries(self, **kw):
            looks["describe"] += 1
            assert kw["status"] == "Running"
            return {"queries": [{"queryId": "q1"}] if looks["describe"] < 4 else []}

        def get_query_results(self, queryId):
            looks["results"] += 1
            return {"status": "Complete", "statistics": {"bytesScanned": 7}, "results": [[{"field": "flows", "value": "1"}]]}

    rows, scanned, status = sg_review.run_query(Logs(), ["g"], "q", 0, 3600)
    assert status == "Complete" and rows == [{"flows": "1"}] and scanned == 7
    assert looks == {"describe": 4, "results": 1}, "results fetched once, when it finished"


def test_the_labeller_finds_the_narrowest_range_as_a_walk_would():
    import random

    doc = sg_review.new_doc("111111111111", "t")
    doc["regions"]["eu-west-1"] = {"snapshot": {"vpcs": [{"id": "vpc-1", "cidrs": ["10.0.0.0/16", "10.0.5.0/24"]}]}}
    lab = sg_review.Labeller(doc, onprem="10.0.0.0/8,192.168.0.0/16", internal="10.0.5.128/25")
    rnd = random.Random(7)
    for _ in range(3000):
        n = rnd.choice([rnd.randrange(2**32), (10 << 24) + rnd.randrange(1 << 17), (192 << 24) + (168 << 16) + rnd.randrange(1 << 16)])
        walk = next((x for x in lab.nets if x[0] <= n <= x[1]), None)
        assert lab._narrowest(n) == walk


def test_coverage_shows_each_days_share_read_and_the_hours_that_failed():
    from datetime import datetime, timedelta

    now = datetime.now().replace(hour=12, minute=0, second=0, microsecond=0).timestamp()
    midnight = datetime.fromtimestamp(now).replace(hour=0)
    y0, y1 = (midnight - timedelta(days=1)).timestamp(), midnight.timestamp()
    spans = [
        ("111122223333", "eu-west-1", y0, y1, "ok"),  # yesterday read in full in one region
        ("111122223333", "af-south-1", y0, y0 + 6 * 3600, "failed"),  # 6 h failed in the other...
        ("111122223333", "af-south-1", y0, y0 + 3600, "ok"),  # ...of which 1 h was read since
        ("111122223333", "eu-west-1", None, None, None),
        ("999988887777", "eu-west-1", y0, y1, "ok"),
        ("999988887777", "eu-west-1", y1, sg_review.read_end(now), "ok"),
        ("not-an-account", "eu-west-1", y0, y1, "ok"),
    ]
    got = sg_review.coverage(spans, 2, now)
    by = {a["account"]: a for a in got["accounts"]}
    assert set(by) == {"111122223333", "999988887777"}
    a = by["111122223333"]
    assert a["regions"] == ["af-south-1", "eu-west-1"]
    assert a["cells"][0] == round(100 * 25 / 48, 1) and a["failed"][0] == 5.0, "failed hours read since are not gaps"
    assert a["cells"][1] == 0.0
    assert by["999988887777"]["cells"] == [100.0, 100.0] and by["999988887777"]["gap_hours"] == 0
    assert got["accounts"][0]["account"] == "111122223333", "most hours missing first"
    assert (got["complete"], got["gaps"]) == (1, 1)


def test_two_formats_in_one_log_group_each_read_only_their_own_lines():
    import re

    a = sg_flows.DEFAULT_FORMAT
    b = ("${account-id} ${interface-id} ${pkt-srcaddr} ${srcport} ${pkt-dstaddr} ${dstport} ${tcp-flags} ${log-status} "
         "${protocol} ${packets} ${bytes} ${action} ${flow-direction} ${traffic-path} ${start} ${end}")
    snap = {"flow_logs": [{"dest": "cloud-watch-logs", "group": "g", "status": "ACTIVE", "format": a},
                          {"dest": "cloud-watch-logs", "group": "g", "status": "ACTIVE", "format": b},
                          {"dest": "cloud-watch-logs", "group": "h", "status": "ACTIVE", "format": a}]}
    qs = sg_flows.query_sets(snap)
    assert all(q.get("strict") for q in qs), "a format sharing a log group is filtered to its own lines"
    assert sg_flows.detail_query(a, [], strict=True).startswith("filter @message like /^")
    assert not sg_flows.detail_query(a, []).startswith("filter"), "a log group with one format is read as before"
    line_a = "2 123456789012 eni-0abc 10.0.0.1 10.0.0.2 443 51000 6 3 120 1700000000 1700000060 REJECT OK"
    line_b = "123456789012 eni-0abc 10.0.0.1 51000 10.0.0.2 443 2 OK 6 3 120 REJECT ingress 1 1700000000 1700000060"
    rx = lambda f: re.compile(sg_flows.shape_filter(f)[len("filter @message like /"):-1])  # noqa: E731
    assert rx(a).match(line_a) and not rx(a).match(line_b)
    assert rx(b).match(line_b) and not rx(b).match(line_a)


def test_rows_misparsed_from_the_other_format_are_dropped_on_load():
    doc = {"chunks": [{"rows": [["51000", "10.0.0.2", "10.0.0.1", "OK", 2, "ingress", 5],
                                ["10.0.0.1", "10.0.0.2", "eni-0abc", "6", 443, "REJECT", 3]]}]}
    assert sg_flows.drop_misparsed(doc) == 1
    assert doc["chunks"][0]["rows"] == [["10.0.0.1", "10.0.0.2", "eni-0abc", "6", 443, "REJECT", 3]]


def test_how_the_internet_reaches_an_interface_igw_tgw_or_nat():
    snap = {"routes": {"read": True, "main": {}, "subnets": {
        "s-igw": {"igw4": True, "via4": "igw"}, "s-tgw": {"igw4": False, "via4": "tgw"},
        "s-nat": {"igw4": False, "via4": "nat"}, "s-old": {"igw4": False}}}}
    e = lambda sub, pub="", kind="EC2 instance": {"subnet": sub, "public": pub, "kind": kind}  # noqa: E731
    assert sg_flows.reach_of(snap, e("s-igw", "1.2.3.4")) == "igw"
    assert sg_flows.reach_of(snap, e("s-igw", "1.2.3.4", "load balancer")) == "lb"
    assert sg_flows.reach_of(snap, e("s-tgw")) == "tgw"
    assert sg_flows.reach_of(snap, e("s-nat")) == "nat"
    assert sg_flows.reach_of(snap, e("s-tgw", "1.2.3.4")) == "public-no-igw"
    assert sg_flows.reach_of(snap, e("s-old")) == "unknown", "a snapshot without default routes is not guessed"
    assert sg_flows.exposure(snap, e("s-tgw"), "8.8.8.8").startswith("TGW")
    assert sg_flows.exposure(snap, e("s-tgw"), "10.0.0.1") == "", "only internet sources"
    assert sg_flows._route_via({"NatGatewayId": "nat-1"}) == "nat"
    assert sg_flows._route_via({"TransitGatewayId": "tgw-1"}) == "tgw"
    assert sg_flows._route_via({"GatewayId": "igw-1"}) == "igw"


# ------------------------------------------------------------------------- revoke commands for ICMP rules
def _held_and_revoked(perm: dict, egress: bool = False, via_snapshot=lambda r: r) -> tuple:
    """(the rule AWS holds, the rule the printed revoke command names), both as sg_db reads them."""
    import shlex

    import sg_db

    perm = {**perm, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    line = sg_review._revoke_cli("eu-west-1", "sg-1", via_snapshot(sg_review._rule(perm)), "0.0.0.0/0", egress=egress)
    argv = shlex.split(line)
    cmd = sg_db.parse_command(argv[argv.index("--") + 1:])
    assert cmd["verb"] == "revoke" and cmd["direction"] == ("out" if egress else "in")
    return list(sg_db.rules_from_permissions([perm], cmd["direction"])), list(sg_db.rules_from_permissions(cmd["perms"], cmd["direction"]))


ICMP_RULES = [("icmp", 8, -1), ("icmp", 3, 4), ("icmp", 8, 0), ("icmp", -1, -1), ("icmp", 0, -1), ("icmp", 0, 0),
              ("1", 8, -1), ("icmpv6", 128, -1), ("58", 128, 0), ("icmpv6", -1, -1)]  # fmt: skip


@pytest.mark.parametrize("egress", [False, True], ids=["ingress", "egress"])
@pytest.mark.parametrize("proto,kind,code", ICMP_RULES, ids=[f"{p}-{t}-{c}" for p, t, c in ICMP_RULES])
def test_the_revoke_command_for_an_icmp_rule_names_the_rule_aws_holds(proto, kind, code, egress):
    held, revoked = _held_and_revoked({"IpProtocol": proto, "FromPort": kind, "ToPort": code}, egress)
    assert revoked == held, "a revoke that names another type or code removes nothing"


@pytest.mark.parametrize("perm", [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}, {"IpProtocol": "udp", "FromPort": 0, "ToPort": 65535},
                                  {"IpProtocol": "47"}, {"IpProtocol": "-1"}], ids=["tcp", "udp-all", "gre", "all"])  # fmt: skip
def test_the_revoke_command_for_other_protocols_names_the_rule_aws_holds(perm):
    held, revoked = _held_and_revoked(perm)
    assert revoked == held


@pytest.mark.parametrize("proto,kind,code", [("icmp", 8, -1), ("icmp", 3, 4), ("icmp", -1, -1), ("icmpv6", 128, 0)])
def test_a_read_saved_before_rules_kept_the_icmp_type_still_gets_a_revoke_that_matches(proto, kind, code):
    old = lambda r: {k: v for k, v in r.items() if k != "icmp"}  # noqa: E731 - a rule as an older version saved it
    held, revoked = _held_and_revoked({"IpProtocol": proto, "FromPort": kind, "ToPort": code}, via_snapshot=old)
    assert revoked == held


def test_a_read_saved_before_cannot_tell_type_0_with_any_code_from_all_icmp_and_names_all_icmp():
    # the known limit: such a rule is saved as 0-65535 either way. All ICMP is the common one, and through
    # sg_db.py exec a revoke that names a rule the group does not hold removes nothing
    old = lambda r: {k: v for k, v in r.items() if k != "icmp"}  # noqa: E731
    held, revoked = _held_and_revoked({"IpProtocol": "icmp", "FromPort": 0, "ToPort": -1}, via_snapshot=old)
    assert held == [("in", "icmp", 0, -1, "0.0.0.0/0")] and revoked == [("in", "icmp", -1, -1, "0.0.0.0/0")]


def test_an_authorize_built_from_flow_logs_keeps_all_icmp():
    # flow logs carry no ICMP type: the port they give is not one, so the fitted rule stays all ICMP
    assert sg_review._perm_arg("1", 0, 0, "198.51.100.0/24") == "IpProtocol=icmp,FromPort=-1,ToPort=-1,IpRanges=[{CidrIp=198.51.100.0/24}]"
    assert sg_review._perm_arg("6", 443, 443, "198.51.100.0/24") == "IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=198.51.100.0/24}]"


def test_common_issues_are_recognised_from_who_and_where():
    enis = {"eni-c": {"desc": "ElastiCache s-afs1-x-prd-cache-001"}, "eni-v": {"svc": "com.amazonaws.elasticache.serverless.af-south-1.vpce-svc-1"}}
    assert sg_flows.refused_hint("10.1.1.2", {"targets": {("eni-v", "6", 6380, "10.0.0.6"): 9}}, enis, {"cat": "internal"}) == "valkey-6380"
    cache = {"targets": {("eni-c", "6", 6380, "10.0.0.5"): 40}}
    assert sg_flows.refused_hint("10.1.1.1", cache, enis, {"cat": "internal"}) == "valkey-6380"
    assert sg_flows.refused_hint("52.116.201.48", {"targets": {}}, enis, {"cat": "internet"}) == "instana"
    gh = {"targets": {("eni-x", "6", 51000, "10.0.0.9"): 3}}
    assert sg_flows.refused_hint("140.82.112.3", gh, enis, {"cat": "internet", "owner": "GITHUB"}) == "github-config"
    late = {"targets": {("eni-x", "6", p, "10.0.0.9"): 1 for p in (40001, 40002, 40003)}}
    assert sg_flows.refused_hint("8.8.8.8", late, enis, {"cat": "internet"}) == "late-resets"
    assert sg_flows.refused_hint("8.8.8.8", late, enis, {"cat": "internet", "group": "scanner"}) == "", "a known scanner scans"
    scan = {"targets": {("eni-x", "6", p, "10.0.0.9"): 1 for p in (22, 3389, 445)}}
    assert sg_flows.refused_hint("8.8.8.8", scan, enis, {"cat": "internet"}) == "", "listening ports: a real scan"


def test_resets_are_put_down_to_kafka_sts_or_idle_rds():
    snap = {"enis": {"eni-k": {"desc": "DO NOT DELETE - Amazon MSK network interface for cluster"},
                     "eni-r": {"desc": "RDSNetworkInterface"}, "eni-s": {"desc": "VPC Endpoint Interface vpce-1"}},
            "privatelink": {"endpoints": [{"service": "com.amazonaws.af-south-1.sts", "enis": ["eni-s"]}]}}
    doc = {"regions": {"af-south-1": {"snapshot": snap}}, "chunks": [
        {"st": "ok", "r": "af-south-1", "s": 0, "e": 3600, "rst": [
            ["10.0.0.1", "10.0.0.9", "eni-k", "6", 9098, 500, "in"], ["10.0.0.1", "10.0.0.8", "eni-s", "6", 443, 100, "in"],
            ["10.0.0.2", "10.0.0.7", "eni-r", "6", 5432, 30, "out"], ["10.0.0.2", "10.0.0.7", "eni-r", "6", 5432, 5, "in"]]}]}
    got = sg_flows.reset_issues(doc)
    assert got["kafka-churn"]["resets"] == 500 and got["kafka-churn"]["top"][0] == ["10.0.0.1", 500]
    assert got["sts-churn"]["resets"] == 100
    assert got["rds-idle"]["resets"] == 30, "only resets RDS sent"
    assert sg_flows.reset_issues({"regions": {}, "chunks": []}) == {}


class _Logs:
    """A fake CloudWatch Logs client: records the groups of each query; only vpc-flow-55 holds a flow."""

    def __init__(self):
        self.calls, self.qs = [], {}

    def start_query(self, logGroupIdentifiers, **_):
        self.calls.append(list(logGroupIdentifiers))
        qid = str(len(self.calls))
        self.qs[qid] = "vpc-flow-55" in logGroupIdentifiers
        return {"queryId": qid}

    def get_query_results(self, queryId):
        rows = []
        if self.qs[queryId]:
            rows = [[{"field": "src", "value": "10.0.1.9"}, {"field": "dst", "value": "10.0.0.5"},
                     {"field": "eni", "value": "eni-55"}, {"field": "proto", "value": "6"},
                     {"field": "dport", "value": "443"}, {"field": "action", "value": "ACCEPT"},
                     {"field": "flows", "value": "3"}]]
        return {"status": "Complete", "results": rows, "statistics": {"bytesScanned": 1}}


def test_log_groups_after_the_50th_are_queried():
    snap = {"flow_logs": [{"dest": "cloud-watch-logs", "group": f"vpc-flow-{i:02d}", "status": "ACTIVE",
                           "format": sg_review.DEFAULT_FORMAT} for i in range(60)]}
    qsets = sg_review.query_sets(snap)
    logs = _Logs()
    (c,) = sg_review.read_chunk(logs, "eu-west-1", 0, 3600, qsets, ["10.0.0.0/16"])
    assert all(len(g) <= 50 for g in logs.calls)
    assert sorted(g for call in logs.calls for g in call) == [f"vpc-flow-{i:02d}" for i in range(60)]
    assert any(r[2] == "eni-55" for r in c["rows"])


def test_one_query_refuses_more_log_groups_than_logs_insights_reads():
    with pytest.raises(ValueError, match="at most 50"):
        sg_review.run_query(_Logs(), [f"g{i}" for i in range(51)], "q", 0, 3600)


def _groups_doc(n):
    """A doc whose one region has n log groups in one format and one hour read before groups were batched."""
    start = 1_790_000_000 // 3600 * 3600
    snap = {"flow_logs": [{"dest": "cloud-watch-logs", "group": f"vpc-flow-{i:02d}", "status": "ACTIVE",
                           "format": sg_review.DEFAULT_FORMAT} for i in range(n)]}
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"query_sets": sg_review.query_sets(snap)}
    old = {"r": "eu-west-1", "s": start, "e": start + 3600, "st": "ok", "b": 5, "rows": [], "pub": [], "pc": False,
           "err": "", "q1": 1}
    doc["chunks"] = [old]
    return doc, old, start


def test_an_hour_read_before_groups_were_batched_is_read_again_only_where_groups_were_missed(monkeypatch):
    many, old, start = _groups_doc(60)
    few, _, _ = _groups_doc(40)
    now = start + 3 * 3600
    missing = lambda d: sg_review.estimate(d, "111122223333", now=now)["ranges"][0]["missing_hours"]
    assert sg_review.missed_groups(many, old) and not sg_review.missed_groups(few, few["chunks"][0])
    on_s3, s3_old, _ = _groups_doc(60)
    on_s3["regions"]["eu-west-1"]["query_sets"].append({"format": sg_review.DEFAULT_FORMAT, "s3": "1", "since": start})
    assert sg_review.missed_groups(on_s3, s3_old), "a slice does not say how it was read: Athena may be newer"
    assert missing(many) == missing(few) + 1, "the hour that missed groups 51 to 60 is read again"

    logs = _Logs()

    class Sess:
        def client(self, *_a, **_k):
            return logs

    monkeypatch.setattr(sg_review, "save", lambda d: None)
    qsets = many["regions"]["eu-west-1"]["query_sets"]
    sg_review.run_read(Sess(), many, [("eu-west-1", start, start + 3600, qsets, ["10.0.0.0/16"])], 1, now)
    assert old not in many["chunks"], "replaced, not counted twice"
    (new,) = many["chunks"]
    assert new["g50"] == 1 and any(r[2] == "eni-55" for r in new["rows"])
    assert missing(many) == missing(few)


def test_plan_read_asks_again_for_an_hour_that_missed_groups_or_outbound(monkeypatch):
    for n, egress, again in ((60, False, True), (40, False, False), (40, True, True)):
        doc, old, start = _groups_doc(n)
        doc["egress"] = egress
        now = start + 3 * 3600
        snap = {"flow_logs": [{"dest": "cloud-watch-logs", "group": f"vpc-flow-{i:02d}", "status": "ACTIVE",
                               "format": sg_review.DEFAULT_FORMAT} for i in range(n)]}
        monkeypatch.setattr(sg_review, "snapshot", lambda _s, _r: snap)
        monkeypatch.setattr(sg_review, "rule_history", lambda *_a: {"events": [], "whole_since": now, "read": True})
        tasks = sg_review.plan_read(object(), doc, ["eu-west-1"], 1, now)
        assert any(s <= start < e for _r, s, e, *_ in tasks) is again
        tasks = sg_review.plan_read(object(), doc, ["eu-west-1"], 1, now, regroup=False)  # as watch asks
        assert not any(s <= start < e for _r, s, e, *_ in tasks), "left to a later read"
        assert doc["chunks"] == [old], "dropped before it was read again"


def test_coverage_measures_today_up_to_the_scan_not_up_to_now():
    from datetime import datetime

    now = datetime.now().replace(hour=15, minute=0, second=0, microsecond=0).timestamp()
    midnight = datetime.fromtimestamp(now).replace(hour=0).timestamp()
    scan_end = midnight + 11 * 3600  # the scan at 11:34 read up to 11:00
    spans = [("111122223333", "eu-west-1", midnight, scan_end, "ok"),
             ("999988887777", "eu-west-1", midnight, scan_end, "ok")]
    got = sg_review.coverage(spans, 1, now, read_at={"111122223333": midnight + 11.5 * 3600})
    by = {a["account"]: a for a in got["accounts"]}
    assert by["111122223333"]["cells"] == [100.0] and by["111122223333"]["gap_hours"] == 0
    assert by["111122223333"]["as_of"] == midnight + 11.5 * 3600 and got["as_of"] == by["111122223333"]["as_of"]
    assert by["999988887777"]["cells"][0] < 100 and by["999988887777"]["as_of"] is None, "no scan time: up to now"



def test_ports_seen_on_a_deleted_interface_count_for_the_rule_that_keeps_its_source(report):
    """A source seen only on an interface since deleted is kept (unattributed), so the port it used must be among
    the rule's ports_used too: narrowed to the others' ports, the rule would keep the source and cut its port."""
    doc = copy.deepcopy(report[0])
    rule = next(r for r in doc["regions"]["eu-west-1"]["snapshot"]["groups"]["sg-0app0000000000001"]["rules"]
                if "10.0.0.0/8" in (r.get("cidrs") or []))
    rule.update({"proto": "6", "from": 0, "to": 65535})
    doc["chunks"][-1]["rows"].append(["10.20.9.9", "10.20.2.250", "eni-0gone", "6", 7777, "ACCEPT", 50])
    row = next(r for r in sg_review.build(doc, "3m", "", demo_sg.INTERNAL)["rules"]
               if r["group"] == "sg-0app0000000000001" and r["source"] == "10.0.0.0/8")
    assert row["unattributed"] >= 1 and row["proto"] == "6"
    assert ("6", 7777) in {tuple(p) for p in row["ports_used"]}
