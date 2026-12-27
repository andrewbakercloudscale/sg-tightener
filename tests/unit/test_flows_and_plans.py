"""Insights splitting, region handling, record parsing, sg_viz and plan properties."""

from __future__ import annotations

import datetime as dt
import gzip
import io
import ipaddress
import json
import random
import re
import tracemalloc

import pytest
from botocore.exceptions import ClientError

import sg_tightener
import sg_viz
from sg_tightener import (
    DEFAULT_LOG_FORMAT_FIELDS,
    AnalyseConfig,
    build_flow_stats_query,
    build_plan,
    flow_records,
    resolve_apply_region,
    run_insights_query,
)
from tests.fixtures import flowgen
from tests.fixtures.flowgen import (
    RECOMMENDED_FIELDS,
    FakeLogs,
    Talker,
    Topology,
    build_sample,
    format_line,
    format_lines,
    generate_records,
    lost,
    sample_topology,
    sample_window,
)

UTC = dt.timezone.utc
T0 = dt.datetime(2026, 11, 1, tzinfo=UTC)


def _records(n_sources: int, hours: int = 24, every: float = 1.0):
    sources = [f"10.{8 + i // 250}.{i % 250}.1" for i in range(n_sources)]
    topo = Topology("eu-west-1", [], [], [Talker(sources, "10.4.1.20", 5432, every=every)])
    return generate_records(topo, T0, T0 + dt.timedelta(hours=hours))


# --------------------------------------------------------------------------- #
# run_insights_query
# --------------------------------------------------------------------------- #

class TestRunInsightsQuery:
    def test_under_the_limit_is_one_query(self):
        logs = FakeLogs(_records(20), DEFAULT_LOG_FORMAT_FIELDS)
        q, col = sg_tightener.build_cloudwatch_query(DEFAULT_LOG_FORMAT_FIELDS)
        rows = run_insights_query(logs, "lg", q, T0, T0 + dt.timedelta(days=1))
        assert len({r[col] for r in rows}) == 20
        assert len(logs.queries) == 1

    def test_at_the_limit_splits_until_complete(self, monkeypatch):
        monkeypatch.setattr(sg_tightener, "INSIGHTS_ROW_LIMIT", 50)
        records = _records(180, every=0.3)
        logs = FakeLogs(records, DEFAULT_LOG_FORMAT_FIELDS)
        q, col = sg_tightener.build_cloudwatch_query(DEFAULT_LOG_FORMAT_FIELDS)
        assert "limit 50" in q
        rows = run_insights_query(logs, "lg", q, T0, T0 + dt.timedelta(days=1))
        assert {r[col] for r in rows} == {r["src"] for r in records}
        # The halves never overlap: no second is read twice.
        spans = sorted((s, e) for _q, s, e in logs.queries[1:])
        leaves = [s for s in spans if not any(o != s and o[0] >= s[0] and o[1] <= s[1] for o in spans)]
        for (s1, e1), (s2, _e2) in zip(leaves, leaves[1:]):
            assert e1 < s2

    def test_an_older_half_the_group_no_longer_holds_is_empty_and_said(self, monkeypatch, caplog):
        """The whole window was answered, so the group holds some of it: the half AWS refuses holds nothing."""
        monkeypatch.setattr(sg_tightener, "INSIGHTS_ROW_LIMIT", 50)
        kept_from = T0 + dt.timedelta(hours=18)
        logs = FakeLogs(_records(60), DEFAULT_LOG_FORMAT_FIELDS, created=kept_from.timestamp())
        q, col = sg_tightener.build_cloudwatch_query(DEFAULT_LOG_FORMAT_FIELDS)
        with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
            rows = run_insights_query(logs, "lg", q, T0, T0 + dt.timedelta(days=1), min_window=dt.timedelta(seconds=1))
        assert len({r[col] for r in rows}) == 60
        assert "lg holds nothing from 2026-11-01T00:00:00+00:00 to 2026-11-01T12:00:00+00:00" in caplog.text

    def test_a_whole_window_the_group_does_not_hold_is_still_an_error(self):
        logs = FakeLogs([], DEFAULT_LOG_FORMAT_FIELDS, created=(T0 + dt.timedelta(days=9)).timestamp())
        with pytest.raises(ClientError, match="retention"):
            run_insights_query(logs, "lg", "stats count() by srcAddr", T0, T0 + dt.timedelta(days=1))

    @pytest.mark.parametrize("code, message", [("MalformedQueryException", "unexpected symbol"),
                                               ("AccessDeniedException", "a policy on log retention denies it")])
    def test_any_other_refusal_of_a_half_is_still_an_error(self, monkeypatch, code, message):
        monkeypatch.setattr(sg_tightener, "INSIGHTS_ROW_LIMIT", 50)

        class Logs(FakeLogs):
            def start_query(self, **kw):
                if self.queries and kw["startTime"] == T0.timestamp():  # the older half only: the newer one answers
                    raise ClientError({"Error": {"Code": code, "Message": message}}, "StartQuery")
                return super().start_query(**kw)

        q, _ = sg_tightener.build_cloudwatch_query(DEFAULT_LOG_FORMAT_FIELDS)
        with pytest.raises(ClientError, match=message):
            run_insights_query(Logs(_records(60), DEFAULT_LOG_FORMAT_FIELDS), "lg", q, T0, T0 + dt.timedelta(days=1))

    def test_refuses_when_even_the_smallest_window_is_full(self):
        logs = FakeLogs(_records(30, hours=1), DEFAULT_LOG_FORMAT_FIELDS)
        q, _ = sg_tightener.build_cloudwatch_query(DEFAULT_LOG_FORMAT_FIELDS)
        with pytest.raises(RuntimeError, match="truncated"):
            run_insights_query(logs, "lg", q, T0, T0 + dt.timedelta(hours=1), limit=5,
                               min_window=dt.timedelta(hours=2))

    def test_failed_query_raises_instead_of_returning_nothing(self):
        class Failed:
            def start_query(self, **kw):
                return {"queryId": "q"}

            def get_query_results(self, queryId):  # noqa: N803
                return {"status": "Failed", "results": []}

        with pytest.raises(RuntimeError, match="Failed"):
            run_insights_query(Failed(), "lg", "q", T0, T0 + dt.timedelta(hours=1))

    def test_polls_with_a_pause(self):
        """Regression: analyse spun on get_query_results with no sleep."""
        class Slow:
            calls = 0

            def start_query(self, **kw):
                return {"queryId": "q"}

            def get_query_results(self, queryId):  # noqa: N803
                self.calls += 1
                return {"status": "Complete" if self.calls > 3 else "Running", "results": []}

        sleeps = []
        run_insights_query(Slow(), "lg", "q", T0, T0 + dt.timedelta(hours=1), sleep=sleeps.append)
        assert sleeps == [1.0, 1.0, 1.0]


# --------------------------------------------------------------------------- #
# Region and window
# --------------------------------------------------------------------------- #

class TestApplyRegion:
    def test_plan_region_wins_over_the_environment(self):
        assert resolve_apply_region({"region": "eu-west-1"}, None, {"AWS_REGION": "us-east-1"}) == "eu-west-1"

    def test_mismatching_flag_is_refused(self):
        with pytest.raises(SystemExit, match="built in eu-west-1"):
            resolve_apply_region({"region": "eu-west-1"}, "us-east-1", {})

    def test_old_plan_falls_back_to_flag_then_environment(self):
        assert resolve_apply_region({}, "ap-south-1", {"AWS_REGION": "us-east-1"}) == "ap-south-1"
        assert resolve_apply_region({}, None, {"AWS_DEFAULT_REGION": "us-east-1"}) == "us-east-1"
        with pytest.raises(SystemExit, match="does not record its region"):
            resolve_apply_region({}, None, {})

    def test_plan_records_its_region(self):
        sg = {"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}
        assert build_plan([sg], ["10.1.1.1"], region="eu-west-1")["region"] == "eu-west-1"


def test_analyse_window_uses_hours_when_given():
    now = dt.datetime(2026, 11, 17, 12, tzinfo=UTC)
    cfg = AnalyseConfig("r", days=1, log_group="lg", s3_bucket=None, s3_prefix=None, out_path="x", hours=2)
    start, end = cfg.window(now)
    assert end - start == dt.timedelta(hours=2)
    cfg.hours = None
    start, end = cfg.window(now)
    assert end - start == dt.timedelta(days=1)


# --------------------------------------------------------------------------- #
# Record parsing and query building
# --------------------------------------------------------------------------- #

class TestFlowRecords:
    def test_recommended_format_round_trip(self):
        topo = sample_topology()
        start, end = sample_window()
        records = generate_records(topo, start, start + dt.timedelta(hours=12))
        parsed = list(flow_records(format_lines(records, RECOMMENDED_FIELDS), RECOMMENDED_FIELDS))
        assert len(parsed) == len(records)
        for got, want in zip(parsed, records):
            for k in ("src", "dst", "dstport", "protocol", "action", "packets", "bytes", "start", "interface"):
                assert got[k] == want[k], k
        # Through the transit gateway the true client is kept, not the hop.
        assert "10.4.250.9" not in {r["src"] for r in parsed}

    def test_default_format_has_no_direction_and_uses_srcaddr(self):
        records = generate_records(sample_topology(), *sample_window())[:50]
        parsed = list(flow_records(format_lines(records, DEFAULT_LOG_FORMAT_FIELDS), DEFAULT_LOG_FORMAT_FIELDS))
        assert all(r["direction"] is None for r in parsed)
        assert {r["src"] for r in parsed} == {r.get("srcaddr", r["src"]) for r in records}

    def test_nodata_records_are_skipped(self):
        line = "2 123456789012 eni-1 - - - - - - - 1418530010 1418530070 - NODATA"
        assert list(flow_records([line], DEFAULT_LOG_FORMAT_FIELDS)) == []


class TestFlowStatsQuery:
    def test_default_format_uses_discovered_names(self):
        q, cols = build_flow_stats_query(DEFAULT_LOG_FORMAT_FIELDS, by=("src", "dst", "dstport"),
                                         action="REJECT")
        assert "parse @message" not in q
        assert 'filter action = "REJECT"' in q
        assert cols["src"] == "srcAddr" and cols["dst"] == "dstAddr" and cols["dstport"] == "dstPort"
        assert q.endswith(f"limit {sg_tightener.INSIGHTS_ROW_LIMIT}")

    def test_custom_format_prefers_packet_addresses_and_drops_egress(self):
        q, cols = build_flow_stats_query(RECOMMENDED_FIELDS, by=("src", "dst"), bin_seconds=3600)
        assert cols["src"] == f"f{RECOMMENDED_FIELDS.index('pkt-srcaddr')}"
        assert cols["dst"] == f"f{RECOMMENDED_FIELDS.index('pkt-dstaddr')}"
        assert f'filter f{RECOMMENDED_FIELDS.index("flow-direction")} = "ingress"' in q
        assert cols["bucket"] == "bin(3600s)"

    def test_missing_field_is_an_error(self):
        with pytest.raises(ValueError, match="dstport"):
            build_flow_stats_query(["srcaddr", "action"], by=("src", "dstport"))


# --------------------------------------------------------------------------- #
# sg_viz
# --------------------------------------------------------------------------- #

class TestSgViz:
    def test_cloudwatch_and_s3_paths_agree(self):
        """The Insights aggregation and the S3 line parser must produce the same flows."""
        start, end = sample_window()
        end = start + dt.timedelta(days=2)
        records = generate_records(sample_topology(), start, end)
        from_s3 = sg_viz.aggregate_records(
            flow_records(format_lines(records, RECOMMENDED_FIELDS), RECOMMENDED_FIELDS), 3600)

        logs = FakeLogs(records, RECOMMENDED_FIELDS)
        q, cols = build_flow_stats_query(RECOMMENDED_FIELDS, by=("src", "dst", "dstport", "protocol", "action", "interface"),
                                         bin_seconds=3600)
        rows = run_insights_query(logs, "lg", q, start, end)
        from_cw = sg_viz.flows_from_insights_rows(rows, cols)
        assert from_cw == from_s3

    def test_split_windows_are_merged(self):
        cols = {"src": "s", "dst": "d", "dstport": "p", "protocol": "pr", "action": "a",
                "bucket": "b", "records": "n", "packets": "pk", "bytes": "by"}
        row = {"s": "10.0.0.1", "d": "10.0.0.2", "p": "443", "pr": "6", "a": "ACCEPT",
               "b": "2026-11-01 10:00:00.000", "n": "2", "pk": "10", "by": "100"}
        flows = sg_viz.flows_from_insights_rows([row, dict(row)], cols)
        assert len(flows) == 1 and flows[0]["records"] == 4 and flows[0]["proto"] == "tcp"

    def test_sample_explains_who_allowed_what(self):
        data = build_sample()
        by_key = {(c["src"], c["dst"], c["port"]): c for c in data["connections"]}
        db = by_key[("10.4.2.10", "10.4.1.20", 5432)]
        assert db["status"] == "accepted"
        assert db["allowed_by"] == ["sg-0db0000000000001: tcp 5432 from 10.0.0.0/8"]
        scan = by_key[("10.66.1.2", "10.4.1.20", 3306)]
        assert scan["status"] == "rejected" and scan["allowed_by"] == []
        # Every flow row points at a real connection and a bucket in the window.
        n = data["window"]["buckets"]
        assert all(0 <= f[0] < len(data["connections"]) and 0 <= f[1] < n for f in data["flows"])

    def test_plan_overlay_marks_the_batch_job_the_plan_would_cut_off(self):
        data = build_sample()
        blocked = [(c["src"], c["port"]) for c in data["connections"] if c["plan_impact"] == "blocked"]
        assert blocked == [("10.9.7.3", 5432)]
        assert data["plan"]["blocked_connections"] == 1
        kept = next(c for c in data["connections"] if c["src"] == "10.4.2.10" and c["port"] == 5432)
        assert kept["plan_impact"] == "kept"

    def test_rejected_connections_are_never_marked(self):
        data = build_sample()
        assert all(c["plan_impact"] is None for c in data["connections"] if c["status"] == "rejected")

    def test_security_group_reference_rules_match_by_source_interface(self):
        perms = {"sg-db": [{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [],
                            "UserIdGroupPairs": [{"GroupId": "sg-app"}]}]}
        ip_groups = {"10.0.0.5": {"sg-app"}}
        assert sg_viz.rules_covering(perms, ["sg-db"], "10.0.0.5", 5432, "tcp", ip_groups) == [
            "sg-db: tcp 5432 from sg-app"]
        assert sg_viz.rules_covering(perms, ["sg-db"], "10.0.0.6", 5432, "tcp", ip_groups) == []

    def test_all_traffic_rule_covers_any_port(self):
        perms = {"sg": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}
        assert sg_viz.rules_covering(perms, ["sg"], "10.1.1.1", 9999, "udp", {}) == [
            "sg: all traffic from 10.0.0.0/8"]

    def test_default_bucket_grows_with_the_window(self):
        assert sg_viz.default_bucket_seconds(T0, T0 + dt.timedelta(days=2)) == 3600
        assert sg_viz.default_bucket_seconds(T0, T0 + dt.timedelta(days=30)) == 6 * 3600
        assert sg_viz.default_bucket_seconds(T0, T0 + dt.timedelta(days=90)) == 86400


# --------------------------------------------------------------------------- #
# Plan property: narrow, never widen
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("seed", range(25))
def test_plan_never_grants_outside_the_rule_it_replaces(seed):
    rng = random.Random(seed)
    blocks = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    sgs = []
    for g in range(rng.randint(1, 4)):
        perms = []
        for _ in range(rng.randint(1, 4)):
            base = ipaddress.ip_network(rng.choice(blocks))
            prefix = rng.randint(base.prefixlen, 23)
            sub = list(base.subnets(new_prefix=prefix)) if prefix - base.prefixlen < 10 else [base]
            net = rng.choice(sub)
            port = rng.choice([22, 443, 5432])
            perms.append({"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                          "IpRanges": [{"CidrIp": str(net)}]})
        sgs.append({"GroupId": f"sg-{g}", "IpPermissions": perms})
    ips = []
    for _ in range(rng.randint(0, 300)):
        net = ipaddress.ip_network(rng.choice(blocks + ["0.0.0.0/0"]))
        ips.append(str(net.network_address + rng.randrange(net.num_addresses)))

    plan = build_plan(sgs, ips, max_rules=rng.choice([5, 20, 60]), tolerance=rng.random())
    for g in plan["groups"]:
        revoked = [(p["FromPort"], ipaddress.ip_network(r["CidrIp"])) for p in g["revoke"] for r in p["IpRanges"]]
        for p in g["authorise"]:
            for r in p["IpRanges"]:
                net = ipaddress.ip_network(r["CidrIp"])
                assert any(port == p["FromPort"] and net.subnet_of(o) for port, o in revoked), (seed, net)


# --------------------------------------------------------------------------- #
# Per-group plans from approved/v2 flows
# --------------------------------------------------------------------------- #

def _rule(port, cidr, proto="tcp", to_port=None):
    return {"IpProtocol": proto, "FromPort": port, "ToPort": to_port or port,
            "IpRanges": [{"CidrIp": cidr}]}


def _group(gid, *perms):
    return {"GroupId": gid, "GroupName": gid, "VpcId": "vpc-1", "IpPermissions": list(perms)}


def _eni(ip, *gids, prefixes=()):
    return {"PrivateIpAddress": ip, "PrivateIpAddresses": [{"PrivateIpAddress": ip}],
            "Groups": [{"GroupId": g} for g in gids],
            "Ipv4Prefixes": [{"Ipv4Prefix": p} for p in prefixes]}


def _flow(src, dst, port, proto="6"):
    return {"src": src, "dst": dst, "dstport": port, "protocol": proto}


def _granted(plan, gid):
    g = next(g for g in plan["groups"] if g["group_id"] == gid)
    return {(p["FromPort"], r["CidrIp"]) for p in g["authorise"] for r in p["IpRanges"]}


class TestFlowMatchesRule:
    @pytest.mark.parametrize("flow, rule, expected", [
        (_flow("a", "b", 443), ("tcp", 443, 443), True),
        (_flow("a", "b", 444), ("tcp", 443, 443), False),
        (_flow("a", "b", 8080), ("tcp", 8000, 8999), True),
        (_flow("a", "b", 443), ("6", 443, 443), True),          # numeric protocol
        (_flow("a", "b", 53, "17"), ("tcp", 53, 53), False),    # udp flow, tcp rule
        (_flow("a", "b", 53, "17"), ("udp", 53, 53), True),
        (_flow("a", "b", 5432), ("-1", None, None), True),      # all traffic
        (_flow("a", "b", 0, "1"), ("icmp", 8, 0), True),        # icmp: type/code not ports
        (_flow("a", "b", 0, "1"), ("tcp", 0, 65535), False),
        ({"src": "a"}, ("tcp", 443, 443), True),                # no port/protocol recorded
        ({**_flow("a", "b", 32768), "dstport_to": 65535}, ("tcp", 40000, 40000), True),  # some port of a range
        ({**_flow("a", "b", 32768), "dstport_to": 65535}, ("tcp", 443, 32768), True),
        ({**_flow("a", "b", 32768), "dstport_to": 65535}, ("tcp", 443, 32767), False),
        ({**_flow("a", "b", 32768), "dstport_to": 39999}, ("tcp", 40000, 40000), False),
    ])
    def test_cases(self, flow, rule, expected):
        assert sg_tightener.flow_matches_rule(flow, *rule) is expected


class TestPerGroupPlan:
    def test_each_group_gets_only_the_sources_that_reached_it(self):
        sgs = [_group("sg-db", _rule(5432, "10.0.0.0/8")), _group("sg-api", _rule(443, "10.0.0.0/8"))]
        enis = [_eni("10.4.1.20", "sg-db"), _eni("10.4.2.10", "sg-api")]
        flows = [_flow("10.4.2.10", "10.4.1.20", 5432), _flow("10.20.33.11", "10.4.2.10", 443)]
        plan = build_plan(sgs, ["10.4.2.10", "10.20.33.11"], flows=flows, interfaces=enis)
        assert plan["attribution"] == "per-group"
        assert _granted(plan, "sg-db") == {(5432, "10.4.2.10/32")}
        assert _granted(plan, "sg-api") == {(443, "10.20.33.11/32")}

    def test_port_must_match_the_rule(self):
        sgs = [_group("sg-api", _rule(443, "10.0.0.0/8"), _rule(9100, "10.4.0.0/16"))]
        enis = [_eni("10.4.2.10", "sg-api")]
        flows = [_flow("10.4.9.50", "10.4.2.10", 9100), _flow("10.4.9.51", "10.4.2.10", 443)]
        plan = build_plan(sgs, ["10.4.9.50", "10.4.9.51"], flows=flows, interfaces=enis)
        assert _granted(plan, "sg-api") == {(9100, "10.4.9.50/32"), (443, "10.4.9.51/32")}

    def test_protocol_must_match_the_rule(self):
        flows = [_flow("10.1.0.5", "10.4.2.10", 443), {**_flow("10.2.0.9", "10.4.2.10", 443), "protocol": "17"}]
        plan = build_plan([_group("sg-api", _rule(443, "10.0.0.0/8"))], ["10.1.0.5", "10.2.0.9"], flows=flows,
                          interfaces=[_eni("10.4.2.10", "sg-api")])
        assert _granted(plan, "sg-api") == {(443, "10.1.0.5/32")}

    def test_a_rule_reached_on_no_matching_port_is_removed_without_evidence(self):
        sgs = [_group("sg-api", _rule(443, "10.0.0.0/8"), _rule(22, "10.0.0.0/8"))]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[_flow("10.1.1.1", "10.4.2.10", 443)],
                          interfaces=[_eni("10.4.2.10", "sg-api")])
        g = plan["groups"][0]
        assert _granted(plan, "sg-api") == {(443, "10.1.1.1/32")}
        assert [(r["from_port"], r["cidr"]) for r in g["removed_without_evidence"]] == [(22, "10.0.0.0/8")]

    def test_every_group_on_the_interface_gets_the_source(self):
        sgs = [_group("sg-a", _rule(443, "10.0.0.0/8")), _group("sg-b", _rule(443, "10.0.0.0/8"))]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[_flow("10.1.1.1", "10.4.2.10", 443)],
                          interfaces=[_eni("10.4.2.10", "sg-a", "sg-b")])
        assert _granted(plan, "sg-a") == _granted(plan, "sg-b") == {(443, "10.1.1.1/32")}

    def test_unknown_destination_is_kept_on_every_admitting_rule_and_reported(self):
        sgs = [_group("sg-db", _rule(5432, "10.0.0.0/8")), _group("sg-api", _rule(443, "10.0.0.0/8"))]
        enis = [_eni("10.4.1.20", "sg-db"), _eni("10.4.2.10", "sg-api")]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[_flow("10.1.1.1", "10.9.9.9", 5432)], interfaces=enis)
        assert plan["unattributed_destinations"] == ["10.9.9.9"] and plan["logged_by_missing_interface"] == []
        assert _granted(plan, "sg-db") == {(5432, "10.1.1.1/32")}
        gone = build_plan(sgs, ["10.1.1.1"], flows=[_iflow("10.1.1.1", "10.9.9.9", 5432, "eni-gone")], interfaces=enis)
        assert gone["logged_by_missing_interface"] == [], "no interface here holds 10.9.9.9: nothing was reused"
        assert _granted(plan, "sg-api") == set()  # port 5432 is not 443

    def test_a_deleted_interface_whose_address_was_reused_keeps_its_groups_sources(self):
        """The record names the interface that logged it. eni-old is gone and eni-new holds its address now:
        the flow is no evidence for sg-new alone, and sg-old (still on a replacement) must keep the source."""
        line = "2 111122223333 eni-old 10.1.1.1 10.4.1.20 40000 5432 6 3 180 1700000000 1700000060 ACCEPT OK"
        (r,) = sg_tightener.flow_records([line], sg_tightener.DEFAULT_LOG_FORMAT_FIELDS)  # the reader analyse uses, so the key names are the real ones
        flow = sg_tightener._flow_entry(r["src"], r["dst"], r["dstport"], r["protocol"], r["interface"])
        assert flow["interface"] == "eni-old"
        sgs = [_group("sg-old", _rule(5432, "10.0.0.0/8")), _group("sg-new", _rule(5432, "10.0.0.0/8"))]
        enis = [_x_eni("eni-new", "vpc-a", "10.4.1.20", "sg-new"), _x_eni("eni-old2", "vpc-a", "10.4.1.99", "sg-old")]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[flow], interfaces=enis)
        assert plan["unattributed_destinations"] == plan["logged_by_missing_interface"] == ["10.4.1.20"]
        live = build_plan(sgs, ["10.1.1.1"], flows=[{**flow, "interface": "eni-new"}], interfaces=enis)
        assert live["logged_by_missing_interface"] == [] and "sg-old" not in {g["group_id"] for g in live["groups"] if g["authorise"]}
        bare = build_plan(sgs, ["10.1.1.1"], flows=[{**flow, "interface": "eni-bare"}],
                          interfaces=[{**_x_eni("eni-bare", "vpc-a", "10.4.1.20"), "InterfaceType": "transit_gateway"}])
        assert bare["unattributed_destinations"] == bare["logged_by_missing_interface"] == [], \
            "an interface with no groups is there: its flow is no evidence, not logged by a missing one"
        assert bare["gateway_hop_records_ignored"] == 1
        assert _granted(plan, "sg-old") == {(5432, "10.1.1.1/32")}, "the group that got the traffic keeps its source"
        dash = build_plan(sgs, ["10.1.1.1"], flows=[{**flow, "interface": "-"}], interfaces=enis)
        assert dash["logged_by_missing_interface"] == dash["unattributed_destinations"] == [], \
            "a dash is no interface id, not a deleted interface: the address decides, as it does with none"
        assert "sg-old" not in {g["group_id"] for g in dash["groups"] if g["authorise"]}
        twice = [*enis, _x_eni("eni-b", "vpc-b", "10.4.1.20", "sg-old")]  # the address in two VPCs, and no interface id
        amb = build_plan(sgs, ["10.1.1.1"], flows=[{**flow, "interface": None}], interfaces=twice)
        assert amb["ambiguous_destinations"] == ["10.4.1.20"] and amb["logged_by_missing_interface"] == []
        assert _granted(plan, "sg-new") == {(5432, "10.1.1.1/32")}, "kept per rule, as any unattributed source is"

    def test_the_sending_sides_copy_from_a_deleted_sender_is_kept_everywhere_not_dropped(self):
        """No flow-direction in the format: eni-client logged its own copy of a connection to the database and
        has since been deleted. Nothing tells that record from a deleted receiver's, so it is kept per rule: the
        plan is wider than the traffic, never narrower. Dropping it when the receiver also logged the
        connection would lose a deleted receiver's evidence whenever the new holder got the same traffic."""
        sgs = [_group("sg-db", _rule(5432, "10.0.0.0/8")), _group("sg-other", _rule(5432, "10.0.0.0/8"))]
        enis = [_x_eni("eni-db", "vpc-a", "10.4.1.20", "sg-db"), _x_eni("eni-x", "vpc-a", "10.4.1.99", "sg-other")]
        flows = [_iflow("10.1.1.1", "10.4.1.20", 5432, "eni-db"), _iflow("10.1.1.1", "10.4.1.20", 5432, "eni-client")]
        plan = build_plan(sgs, ["10.1.1.1"], flows=flows, interfaces=enis)
        assert plan["unattributed_destinations"] == ["10.4.1.20"] and plan["sender_side_records_ignored"] == 0
        assert _granted(plan, "sg-db") == _granted(plan, "sg-other") == {(5432, "10.1.1.1/32")}

    @pytest.mark.parametrize("kind", ["transit_gateway", "nat_gateway", "natGateway", "gateway_load_balancer",
                                      "gateway_load_balancer_endpoint"])  # written out: not read from the code under test
    def test_a_record_to_a_groupless_gateway_interface_is_no_evidence_for_any_group(self, kind):
        """A host calling out through a transit gateway: the record logged by the attachment's interface has that
        interface's own address as its destination, and the interface carries no group. No group's rule decided
        it, so it must not be kept on every group. A record to an interface that is gone still is. The same for
        each gateway's InterfaceType, NAT in both the API's spelling and the SDK model's."""
        sgs = [_group("sg-app", _rule(443, "10.0.0.0/8")), _group("sg-other", _rule(443, "10.0.0.0/8"))]
        enis = [_x_eni("eni-app", "vpc-a", "10.1.0.10", "sg-app"), _x_eni("eni-other", "vpc-a", "10.1.0.20", "sg-other"),
                {**_x_eni("eni-tgw", "vpc-a", "10.1.0.5"), "InterfaceType": kind}]
        flows = [_iflow("10.1.0.30", "10.1.0.5", 443, "eni-tgw"), _iflow("10.1.0.40", "10.1.0.9", 443, "eni-gone")]
        plan = build_plan(sgs, ["10.1.0.30", "10.1.0.40"], flows=flows, interfaces=enis)
        for gid in ("sg-app", "sg-other"):
            assert _granted(plan, gid) == {(443, "10.1.0.40/32")}, "the gone interface's source kept, the gateway's not"
        assert plan["gateway_hop_records_ignored"] == 1 and plan["unattributed_destinations"] == ["10.1.0.9"]
        enis[2]["Groups"] = [{"GroupId": "sg-app"}]  # never so in AWS, but a group on it would decide its records
        held = build_plan(sgs, ["10.1.0.30"], flows=flows[:1], interfaces=enis)
        assert _granted(held, "sg-app") == {(443, "10.1.0.30/32")} and held["gateway_hop_records_ignored"] == 0

    @pytest.mark.parametrize("kind", [None, "interface", "network_load_balancer", "nat-gateway", "Transit_Gateway"])
    def test_a_record_to_any_other_groupless_interface_is_kept_on_every_admitting_group(self, kind):
        """Only a gateway's interface is a hop no group decided. Any other interface with no group (an NLB without
        groups, an interface whose groups were not read, a type this version does not know or spells otherwise)
        is unattributed, as before gateway hops were dropped: its source is kept wherever a rule admits it."""
        sgs = [_group("sg-app", _rule(443, "10.0.0.0/8")), _group("sg-other", _rule(443, "10.0.0.0/8"))]
        bare = _x_eni("eni-bare", "vpc-a", "10.1.0.5")
        enis = [_x_eni("eni-app", "vpc-a", "10.1.0.10", "sg-app"), _x_eni("eni-other", "vpc-a", "10.1.0.20", "sg-other"),
                {**bare, "InterfaceType": kind} if kind else bare]
        plan = build_plan(sgs, ["10.1.0.30"], flows=[_iflow("10.1.0.30", "10.1.0.5", 443, "eni-bare")], interfaces=enis)
        for gid in ("sg-app", "sg-other"):
            assert _granted(plan, gid) == {(443, "10.1.0.30/32")}
        assert plan["gateway_hop_records_ignored"] == 0 and plan["unattributed_destinations"] == ["10.1.0.5"]
        assert plan["logged_by_missing_interface"] == [], "the interface is here: it logged the record"

    def test_missing_destination_counts_as_unknown(self):
        sgs = [_group("sg-db", _rule(5432, "10.0.0.0/8"))]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[{"src": "10.1.1.1", "dst": None,
                                                     "dstport": 5432, "protocol": "6"}],
                          interfaces=[_eni("10.4.1.20", "sg-db")])
        assert plan["unattributed_destinations"] == ["-"]
        assert _granted(plan, "sg-db") == {(5432, "10.1.1.1/32")}

    def test_hand_added_ip_without_a_flow_is_kept_per_rule(self):
        sgs = [_group("sg-db", _rule(5432, "10.0.0.0/8")), _group("sg-api", _rule(443, "10.0.0.0/8"))]
        enis = [_eni("10.4.1.20", "sg-db"), _eni("10.4.2.10", "sg-api")]
        plan = build_plan(sgs, ["10.4.2.10", "10.7.7.7"],
                          flows=[_flow("10.4.2.10", "10.4.1.20", 5432)], interfaces=enis)
        assert plan["sources_without_flows"] == ["10.7.7.7"]
        assert _granted(plan, "sg-api") == {(443, "10.7.7.7/32")}
        assert (5432, "10.7.7.7/32") in _granted(plan, "sg-db")

    def test_delegated_prefix_maps_pod_addresses_to_the_node_groups(self):
        sgs = [_group("sg-pods", _rule(8080, "10.0.0.0/8"))]
        enis = [_eni("10.4.3.5", "sg-pods", prefixes=["10.4.3.16/28"])]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[_flow("10.1.1.1", "10.4.3.20", 8080)],
                          interfaces=enis)
        assert plan["unattributed_destinations"] == []
        assert _granted(plan, "sg-pods") == {(8080, "10.1.1.1/32")}

    def test_without_flows_the_plan_is_per_rule(self):
        sgs = [_group("sg-db", _rule(5432, "10.0.0.0/8"))]
        plan = build_plan(sgs, ["10.1.1.1"])
        assert plan["attribution"] == "per-rule"
        assert _granted(plan, "sg-db") == {(5432, "10.1.1.1/32")}

    def test_public_sources_in_flows_never_reach_private_rules(self):
        sgs = [_group("sg-api", _rule(443, "10.0.0.0/8"))]
        plan = build_plan(sgs, ["8.8.8.8"], flows=[_flow("8.8.8.8", "10.4.2.10", 443)],
                          interfaces=[_eni("10.4.2.10", "sg-api")])
        assert _granted(plan, "sg-api") == set()


class TestFlowKeys:
    def test_default_and_recommended_formats_record_destinations(self):
        keys = ("src", "dst", "dstport", "protocol", "interface")
        assert sg_tightener.flow_keys_for(DEFAULT_LOG_FORMAT_FIELDS) == keys
        assert sg_tightener.flow_keys_for(RECOMMENDED_FIELDS) == keys

    def test_protocol_is_optional_destination_is_not(self):
        assert sg_tightener.flow_keys_for(["srcaddr", "dstaddr", "dstport", "action"]) == ("src", "dst", "dstport")
        assert sg_tightener.flow_keys_for(["srcaddr", "dstaddr", "action"]) is None
        assert sg_tightener.flow_keys_for(["srcaddr", "dstport", "action"]) is None


def test_version_flag_prints_the_version(capsys):
    import pytest

    import sg_tightener

    with pytest.raises(SystemExit) as exc:
        sg_tightener.main(["--version"])
    assert exc.value.code == 0
    assert sg_tightener.__version__ in capsys.readouterr().out


# --------------------------------------------------------------------------- #
# Rules apply can execute, flow-log coverage, PrivateLink
# --------------------------------------------------------------------------- #

class TestPlanIsExecutable:
    def test_all_traffic_rule_sends_no_null_ports(self):
        """Regression: "-1" rules have no ports and the plan sent FromPort/ToPort
        of None, which boto3 rejects, so apply halted on every such group."""
        sgs = [_group("sg-a", {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]})]
        plan = build_plan(sgs, ["10.1.1.1"], flows=[_flow("10.1.1.1", "10.4.2.10", 22), _flow("10.1.1.1", "10.4.2.10", 0, "1")],
                          interfaces=[_eni("10.4.2.10", "sg-a")])  # ICMP seen: it stays all traffic
        g = plan["groups"][0]
        for perm in g["revoke"] + g["restore"] + g["authorise"]:
            assert "FromPort" not in perm and "ToPort" not in perm, perm
        assert g["authorise"][0]["IpRanges"][0]["CidrIp"] == "10.1.1.1/32"

    def test_old_plans_with_null_ports_are_cleaned_before_sending(self):
        perms = [{"IpProtocol": "-1", "FromPort": None, "ToPort": None, "IpRanges": []},
                 {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 0, "IpRanges": []}]
        assert sg_tightener._clean_permissions(perms) == [
            {"IpProtocol": "-1", "IpRanges": []},
            {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 0, "IpRanges": []}]

    def test_replacement_already_kept_by_a_narrow_rule_is_not_authorised_again(self):
        """Regression: the /32 already existed as an untouched rule, so the
        authorise failed as a duplicate AFTER the broad rule was revoked."""
        sgs = [_group("sg-a", _rule(443, "10.0.0.0/8"), _rule(443, "10.1.2.3/32"))]
        plan = build_plan(sgs, ["10.1.2.3", "10.9.0.1"],
                          flows=[_flow("10.1.2.3", "10.4.2.10", 443), _flow("10.9.0.1", "10.4.2.10", 443)],
                          interfaces=[_eni("10.4.2.10", "sg-a")])
        assert _granted(plan, "sg-a") == {(443, "10.9.0.1/32")}
        assert plan["groups"][0]["removed_without_evidence"] == []

    def test_kept_rule_on_another_port_does_not_count(self):
        sgs = [_group("sg-a", _rule(443, "10.0.0.0/8"), _rule(22, "10.1.2.3/32"))]
        plan = build_plan(sgs, ["10.1.2.3"], flows=[_flow("10.1.2.3", "10.4.2.10", 443)],
                          interfaces=[_eni("10.4.2.10", "sg-a")])
        assert _granted(plan, "sg-a") == {(443, "10.1.2.3/32")}


def _vpc_group(gid, vpc):
    return {"GroupId": gid, "GroupName": gid, "VpcId": vpc, "IpPermissions": [_rule(443, "10.0.0.0/8")]}


def _placed_eni(eni_id, subnet, *gids, ip="10.4.2.10", **extra):
    return {"NetworkInterfaceId": eni_id, "SubnetId": subnet, "PrivateIpAddress": ip,
            "Groups": [{"GroupId": g} for g in gids], **extra}


class TestFlowLogCoverage:
    def test_check_records_the_resources_the_flow_logs_capture(self):
        logs = [{"FlowLogId": "fl-1", "FlowLogStatus": "ACTIVE", "TrafficType": "ALL",
                 "ResourceId": "vpc-1", "LogFormat": ""},
                {"FlowLogId": "fl-2", "FlowLogStatus": "ACTIVE", "TrafficType": "ALL",
                 "ResourceId": "subnet-9", "LogFormat": ""}]
        assert sg_tightener.check_flow_log_config(logs).resources == ["subnet-9", "vpc-1"]
        assert sg_tightener.check_flow_log_config([]).resources is None

    def test_group_in_an_unlogged_vpc_is_skipped(self):
        sgs = [_vpc_group("sg-in", "vpc-1"), _vpc_group("sg-out", "vpc-2")]
        skip = sg_tightener.groups_outside_flow_log_coverage(sgs, [], ["vpc-1"])
        assert list(skip) == ["sg-out"]

    def test_subnet_and_interface_logs_cover_a_group_only_when_every_interface_is_covered(self):
        sgs = [_vpc_group("sg-sub", "vpc-2"), _vpc_group("sg-eni", "vpc-2"),
               _vpc_group("sg-part", "vpc-2"), _vpc_group("sg-none", "vpc-2")]
        enis = [_placed_eni("eni-1", "subnet-a", "sg-sub", "sg-part"),
                _placed_eni("eni-2", "subnet-b", "sg-eni"),
                _placed_eni("eni-3", "subnet-b", "sg-part")]
        skip = sg_tightener.groups_outside_flow_log_coverage(sgs, enis, ["subnet-a", "eni-2"])
        assert sorted(skip) == ["sg-none", "sg-part"]

    @staticmethod
    def _plan(monkeypatch, resources, flows=None, **kw):
        monkeypatch.setattr(sg_tightener, "_list_security_groups",
                            lambda r: [_vpc_group("sg-in", "vpc-1"), _vpc_group("sg-out", "vpc-2")])
        enis = [_placed_eni("eni-1", "subnet-a", "sg-in", VpcId="vpc-1"),  # a group on no interface is held back
                _placed_eni("eni-2", "subnet-b", "sg-out", ip="10.5.2.10", VpcId="vpc-2")]
        monkeypatch.setattr(sg_tightener, "_list_network_interfaces", lambda r: enis)
        monkeypatch.setattr(sg_tightener, "_list_privatelink_services", lambda r: ([], []))
        monkeypatch.setattr(sg_tightener, "_list_vpc_ipv6", lambda r: [])
        approved = {"flow_log_check": {"resources": resources}, "ips": ["10.1.1.1"]}
        if flows is not None:  # an approved/v2 file, planned per group
            approved.update(schema=sg_tightener.APPROVED_SCHEMA_V2, flows=flows)
        return sg_tightener.plan_from_approved(approved, "eu-west-1", **kw)

    def test_unknown_coverage_refuses_to_plan_before_listing_anything(self, monkeypatch):
        def listed(r):
            raise AssertionError("listed the region before refusing")
        monkeypatch.setattr(sg_tightener, "_list_security_groups", listed)
        monkeypatch.setattr(sg_tightener, "_list_network_interfaces", listed)
        with pytest.raises(SystemExit, match="--no-coverage-check"):
            sg_tightener.plan_from_approved({"flow_log_check": {"resources": None}, "ips": []}, "eu-west-1")

    @pytest.mark.parametrize("resources, kw, want", [(["vpc-1"], {}, True), (None, {"coverage_check": False}, False)])
    def test_per_group_plan_records_coverage_checked(self, monkeypatch, resources, kw, want):
        flows = [{"src": "10.1.1.1", "dst": "10.2.0.5", "dstport": 443, "protocol": "6", "interface": "eni-1"}]
        plan = self._plan(monkeypatch, resources, flows, **kw)
        assert "unattributed_destinations" in plan  # the per-group path, not the per-rule one
        assert plan["coverage_checked"] is want

    @pytest.mark.parametrize("missing, why", [({"cut_hours": 2.0}, "2.0 hours .* row limit"), ({"failed_hours": 3.0}, "3.0 hours .* failed to read"),
                                              ({"cut_hours": 2.0, "failed_hours": 3.0}, "2.0 hours .* row limit.* and 3.0 hours .* failed")])
    def test_a_list_with_hours_missing_is_planned_only_when_asked(self, monkeypatch, missing, why):
        approved = {"flow_log_check": {"resources": ["vpc-1"], **missing}, "ips": []}
        with pytest.raises(SystemExit, match=why):
            sg_tightener.plan_from_approved(approved, "eu-west-1")
        for flows in (None, [{"src": "10.1.1.1", "dst": "10.2.0.5", "dstport": 443, "protocol": "6", "interface": "eni-1"}]):
            self._plan(monkeypatch, ["vpc-1"], flows)  # lists the made-up region
            assert sg_tightener.plan_from_approved({**approved, "flows": flows}, "eu-west-1", coverage_check=False)["coverage_checked"] is False

    def test_unknown_coverage_plans_every_group_when_asked_and_says_so(self, monkeypatch):
        plan = self._plan(monkeypatch, None, coverage_check=False)
        assert sorted(g["group_id"] for g in plan["groups"]) == ["sg-in", "sg-out"]
        assert plan["coverage_checked"] is False

    def test_known_coverage_holds_back_uncovered_groups_and_says_so(self, monkeypatch):
        plan = self._plan(monkeypatch, ["vpc-1"])
        assert [g["group_id"] for g in plan["groups"]] == ["sg-in"]
        assert [g["group_id"] for g in plan["skipped_groups"]] == ["sg-out"]
        assert plan["coverage_checked"] is True

    def test_plan_cli_passes_no_coverage_check(self, monkeypatch, tmp_path):
        seen = {}
        monkeypatch.setattr(sg_tightener, "plan_from_approved",
                            lambda a, r, **kw: seen.update(kw) or {"groups": []})
        monkeypatch.setattr(sg_tightener, "caller_arn", lambda: "")
        (tmp_path / "a.json").write_text("{}")
        out = str(tmp_path / "p.json")
        for extra, want in (([], True), (["--no-coverage-check"], False)):
            sg_tightener.main(["plan", "--region", "eu-west-1", "--approved", str(tmp_path / "a.json"),
                               "--out", out, *extra])
            assert seen["coverage_check"] is want

    def test_coverage_known_to_be_nothing_skips_every_group(self):  # only Parquet flow logs matched
        assert list(sg_tightener.groups_outside_flow_log_coverage([_vpc_group("sg", "vpc-2")], [], [])) == ["sg"]

    def test_skipped_groups_are_left_alone_and_listed(self):
        sgs = [_vpc_group("sg-in", "vpc-1"), _vpc_group("sg-out", "vpc-2")]
        plan = build_plan(sgs, ["10.1.1.1"], skip={"sg-out": "not logged"})
        assert [g["group_id"] for g in plan["groups"]] == ["sg-in"]
        assert plan["skipped_groups"] == [{"group_id": "sg-out", "group_name": "sg-out",
                                           "reason": "not logged"}]


NLB_ARN = "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/net/orders/50dc6c495c0c9188"


def _nlb_eni(eni_id, *gids):
    return _placed_eni(eni_id, "subnet-a", *gids, ip="10.4.5.5", InterfaceType="network_load_balancer",
                       RequesterManaged=True, Description="ELB net/orders/50dc6c495c0c9188")


def _endpoint_service():
    return [{"ServiceId": "vpce-svc-0abc", "NetworkLoadBalancerArns": [NLB_ARN]}]


class TestPrivateLink:
    def test_provider_nlb_group_is_never_planned(self):
        """Flow logs miss endpoint-to-NLB traffic, so the NLB group would show
        no evidence and lose every consumer."""
        lbs = [{"LoadBalancerArn": NLB_ARN, "SecurityGroups": ["sg-nlb"],
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "on"}]
        skip = sg_tightener.privatelink_provider_groups([_nlb_eni("eni-n", "sg-nlb")],
                                                        _endpoint_service(), lbs)
        assert list(skip) == ["sg-nlb"]
        assert "vpce-svc-0abc" in skip["sg-nlb"] and "orders" in skip["sg-nlb"]

    def test_enforcement_off_means_the_rules_do_not_see_privatelink_traffic(self):
        lbs = [{"LoadBalancerArn": NLB_ARN, "SecurityGroups": ["sg-nlb"],
                "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic": "off"}]
        assert sg_tightener.privatelink_provider_groups([], _endpoint_service(), lbs) == {}

    def test_without_the_nlb_description_the_interface_groups_are_used_and_enforcement_assumed(self):
        skip = sg_tightener.privatelink_provider_groups([_nlb_eni("eni-n", "sg-nlb")],
                                                        _endpoint_service(), None)
        assert list(skip) == ["sg-nlb"]

    def test_unlisted_endpoint_services_hold_back_every_load_balancer_group(self):
        enis = [_nlb_eni("eni-n", "sg-nlb"), _placed_eni("eni-i", "subnet-a", "sg-app")]
        assert list(sg_tightener.privatelink_provider_groups(enis, None, None)) == ["sg-nlb"]

    def test_nlb_without_an_endpoint_service_is_planned_as_usual(self):
        assert sg_tightener.privatelink_provider_groups([_nlb_eni("eni-n", "sg-nlb")], [], []) == {}

    def test_interface_endpoint_group_is_tightened_to_the_clients_that_used_it(self):
        """Consumer side: an interface endpoint's ENI carries its group and
        flow logs record client-to-endpoint traffic, so it plans like any
        other interface."""
        sgs = [_group("sg-vpce", _rule(443, "10.0.0.0/8")), _group("sg-app", _rule(443, "10.0.0.0/8"))]
        enis = [_placed_eni("eni-e", "subnet-a", "sg-vpce", ip="10.4.8.8", InterfaceType="vpc_endpoint",
                            RequesterManaged=True, Description="VPC Endpoint Interface vpce-0123"),
                _placed_eni("eni-a", "subnet-a", "sg-app", ip="10.4.2.10")]
        flows = [_flow("10.4.2.10", "10.4.8.8", 443), _flow("10.20.0.7", "10.4.2.10", 443)]
        plan = build_plan(sgs, ["10.4.2.10", "10.20.0.7"], flows=flows, interfaces=enis)
        assert _granted(plan, "sg-vpce") == {(443, "10.4.2.10/32")}
        assert _granted(plan, "sg-app") == {(443, "10.20.0.7/32")}
        assert plan["unattributed_destinations"] == []


# --------------------------------------------------------------------------- #
# sg_extend: destination resolution and authorise outcomes
# --------------------------------------------------------------------------- #

def _x_eni(eni_id, vpc, ip, *gids, prefixes=()):
    return {"NetworkInterfaceId": eni_id, "VpcId": vpc, "PrivateIpAddress": ip,
            "PrivateIpAddresses": [{"PrivateIpAddress": ip}],
            "Ipv4Prefixes": [{"Ipv4Prefix": p} for p in prefixes],
            "Groups": [{"GroupId": g} for g in gids]}


class TestSgExtendResolution:
    ENIS = [_x_eni("eni-a", "vpc-a", "10.0.1.5", "sg-a"),
            _x_eni("eni-b", "vpc-b", "10.0.1.5", "sg-b"),       # same address, other VPC
            _x_eni("eni-node", "vpc-a", "10.0.3.4", "sg-pods", prefixes=["10.0.3.16/28"])]

    def test_interface_id_picks_the_vpc_even_when_addresses_overlap(self):
        import sg_extend
        out = sg_extend.resolve_destination_groups(self.ENIS, [("10.0.1.5", "eni-a")])
        assert out == {("10.0.1.5", "eni-a"): {"sg-a"}}

    def test_overlapping_address_without_interface_id_is_refused(self, caplog):
        import sg_extend
        with caplog.at_level("WARNING", logger="sg_extend"):
            assert sg_extend.resolve_destination_groups(self.ENIS, [("10.0.1.5", None)]) == {}
        assert "2 VPCs" in caplog.text

    def test_delegated_prefix_resolves_pod_addresses(self):
        import sg_extend
        out = sg_extend.resolve_destination_groups(
            self.ENIS, [("10.0.3.20", None), ("10.0.3.21", "eni-node")])
        assert out == {("10.0.3.20", None): {"sg-pods"}, ("10.0.3.21", "eni-node"): {"sg-pods"}}

    def test_a_reject_logged_by_a_deleted_interface_opens_nothing_on_the_address_new_holder(self, caplog):
        import sg_extend
        with caplog.at_level("WARNING", logger="sg_extend"):
            assert sg_extend.resolve_destination_groups(
                self.ENIS[2:], [("10.0.3.4", "eni-gone"), ("10.0.3.20", "eni-gone2")]) == {}
        assert caplog.text.count("\n") == 1, "one line however many there are"
        assert "2 destination(s) were logged by an interface that is not in this region now" in caplog.text
        assert caplog.text.endswith("10.0.3.20 (eni-gone2), 10.0.3.4 (eni-gone)\n")
        caplog.clear()
        with caplog.at_level("WARNING", logger="sg_extend"):
            sg_extend.resolve_destination_groups(self.ENIS[2:], [("10.0.3.4", f"eni-{n:02d}") for n in range(21)])
        assert "21 destination(s)" in caplog.text and "(eni-19) ...\n" in caplog.text and "eni-20" not in caplog.text
        caplog.clear()
        with caplog.at_level("WARNING", logger="sg_extend"):  # nobody holds the address: left out as before, no line
            assert sg_extend.resolve_destination_groups(self.ENIS[2:], [("10.7.7.7", "eni-gone")]) == {}
        assert caplog.text == ""

    def test_record_from_the_sending_interface_is_ignored(self):
        """Without flow-direction an egress reject is logged by the sender's
        interface; its groups must not get an ingress rule."""
        import sg_extend
        assert sg_extend.resolve_destination_groups(self.ENIS, [("10.9.9.9", "eni-a")]) == {}


class _FakeEc2:
    def __init__(self, existing=(), fail=None):
        self.existing = set(existing)
        self.fail = fail
        self.calls = []

    def authorize_security_group_ingress(self, GroupId, IpPermissions):  # noqa: N803
        import botocore.exceptions
        self.calls.append(IpPermissions)
        if self.fail:
            raise self.fail
        cidrs = {r["CidrIp"] for p in IpPermissions for r in p["IpRanges"]}
        if cidrs & self.existing:
            raise botocore.exceptions.ClientError(
                {"Error": {"Code": "InvalidPermission.Duplicate", "Message": "dup"}}, "Authorize")
        self.existing |= cidrs


class TestSgExtendAuthorise:
    PERMS = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
              "IpRanges": [{"CidrIp": "10.1.0.1/32"}, {"CidrIp": "10.1.0.2/32"}]}]
    SG = {"GroupId": "sg-a", "IpPermissions": []}

    def test_one_duplicate_no_longer_drops_the_other_rules(self):
        """Regression: the call is all or nothing, so one duplicate added
        nothing while the run reported partial success."""
        import sg_extend
        ec2 = _FakeEc2(existing={"10.1.0.1/32"})
        out = sg_extend._apply_to_group(ec2, "sg-a", self.SG, self.PERMS, max_rules=60)
        assert out["status"] == "ADDED" and out["added_rules"] == 1
        assert "10.1.0.2/32" in ec2.existing
        assert [r["IpRanges"][0]["CidrIp"] for r in out["already_present"]] == ["10.1.0.1/32"]

    def test_connection_error_is_reported_not_raised(self):
        import botocore.exceptions
        import sg_extend
        ec2 = _FakeEc2(fail=botocore.exceptions.EndpointConnectionError(endpoint_url="https://ec2"))
        out = sg_extend._apply_to_group(ec2, "sg-a", self.SG, self.PERMS, max_rules=60)
        assert out["status"] == "ERROR"

    def test_describe_groups_survives_an_unknown_id(self):
        import botocore.exceptions
        import sg_extend

        class Ec2:
            def describe_security_groups(self, GroupIds):  # noqa: N803
                if "sg-typo" in GroupIds:
                    raise botocore.exceptions.ClientError(
                        {"Error": {"Code": "InvalidGroup.NotFound", "Message": "no"}}, "Describe")
                return {"SecurityGroups": [{"GroupId": g} for g in GroupIds]}

        assert set(sg_extend.describe_groups(Ec2(), ["sg-a", "sg-typo", "sg-b"])) == {"sg-a", "sg-b"}


# --------------------------------------------------------------------------- #
# Overlapping VPCs, sender-side records, pod prefixes (plan, sg_viz)
# --------------------------------------------------------------------------- #

def _iflow(src, dst, port, iface):
    return {**_flow(src, dst, port), "interface": iface}


class TestPlanAcrossOverlappingVpcs:
    SGS = [_group("sg-a", _rule(443, "10.0.0.0/8")), _group("sg-b", _rule(443, "10.0.0.0/8"))]
    ENIS = [_x_eni("eni-a", "vpc-a", "10.0.1.5", "sg-a"), _x_eni("eni-b", "vpc-b", "10.0.1.5", "sg-b")]

    def test_interface_id_gives_the_source_only_to_the_vpc_it_reached(self):
        """Regression: matching by address alone granted the source on the
        twin VPC's group too."""
        plan = build_plan(self.SGS, ["10.9.0.1"], flows=[_iflow("10.9.0.1", "10.0.1.5", 443, "eni-a")],
                          interfaces=self.ENIS)
        assert _granted(plan, "sg-a") == {(443, "10.9.0.1/32")}
        assert _granted(plan, "sg-b") == set()
        assert plan["ambiguous_destinations"] == []

    def test_without_interface_id_an_overlapping_address_is_kept_per_rule_and_reported(self):
        plan = build_plan(self.SGS, ["10.9.0.1"], flows=[_flow("10.9.0.1", "10.0.1.5", 443)],
                          interfaces=self.ENIS)
        assert plan["ambiguous_destinations"] == ["10.0.1.5"]
        assert _granted(plan, "sg-a") == _granted(plan, "sg-b") == {(443, "10.9.0.1/32")}

    def test_record_logged_by_the_sender_is_not_evidence_for_anyone(self):
        sgs = [_group("sg-a", _rule(443, "10.0.0.0/8"))]
        enis = [_x_eni("eni-a", "vpc-a", "10.0.1.5", "sg-a")]
        plan = build_plan(sgs, ["10.0.1.5"], flows=[_iflow("10.0.1.5", "10.7.7.7", 443, "eni-a")],
                          interfaces=enis)
        assert plan["sender_side_records_ignored"] == 1
        assert plan["unattributed_destinations"] == []
        assert _granted(plan, "sg-a") == set()


def _viz_iface(eni, ip, groups, vpc="vpc-a", prefixes=()):
    return {"eni": eni, "ips": [ip], "groups": list(groups), "description": "", "vpc_id": vpc,
            "subnet_id": None, "type": "interface", "instance_id": None, "prefixes": list(prefixes)}


def _viz_flow(src, dst, port, iface=None, action="ACCEPT"):
    return {"src": src, "dst": dst, "port": port, "proto": "tcp", "action": action,
            "bucket": int(T0.timestamp()), "iface": iface, "records": 1, "packets": 5, "bytes": 500}


def _viz(flows, interfaces, groups):
    return sg_viz.build_viz_data(region="eu-west-1", start=T0, end=T0 + dt.timedelta(hours=2),
                                 bucket_seconds=3600, flows=flows, interfaces=interfaces, groups=groups,
                                 flow_log_check={"verified": True, "fields": [], "warnings": []},
                                 source="test")


class TestSgVizResolution:
    def test_a_flow_logged_by_a_deleted_interface_is_not_drawn_on_the_address_new_holder(self):
        db = {"GroupId": "sg-db", "IpPermissions": [_rule(5432, "10.0.0.0/8")]}
        data = _viz([_viz_flow("10.0.2.10", "10.0.1.20", 5432, iface="eni-gone")],
                    [_viz_iface("eni-db", "10.0.1.20", ["sg-db"])], [db])
        (conn,) = data["connections"]
        assert conn["eni"] is None and conn["groups"] == [] and conn["allowed_by"] == []
        (said,) = data["flow_log_check"]["warnings"]
        assert said.startswith("1 destination address(es) have flows logged by an interface that is not in this region")
        assert said.endswith(": 10.0.1.20")
        nobody = _viz([_viz_flow("10.0.2.10", "10.0.9.9", 5432, iface="eni-gone")],
                      [_viz_iface("eni-db", "10.0.1.20", ["sg-db"])], [db])
        assert nobody["flow_log_check"]["warnings"] == [], "an address nobody holds was always shown this way"

    def test_security_group_reference_matches_a_source_that_is_never_a_destination(self):
        """Regression: only destination interfaces were indexed, so a rule
        referencing the client's group never matched in a real export."""
        db = {"GroupId": "sg-db", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
              "UserIdGroupPairs": [{"GroupId": "sg-app"}]}]}
        data = _viz([_viz_flow("10.0.2.10", "10.0.1.20", 5432)],
                    [_viz_iface("eni-db", "10.0.1.20", ["sg-db"]), _viz_iface("eni-app", "10.0.2.10", ["sg-app"])],
                    [db])
        (conn,) = data["connections"]
        assert conn["src_groups"] == ["sg-app"] and conn["allowed_by"] == ["sg-db: tcp 5432 from sg-app"]
        assert {i["eni"] for i in data["interfaces"]} == {"eni-db", "eni-app"}

    def test_pod_address_inside_a_delegated_prefix_resolves_to_the_node(self):
        data = _viz([_viz_flow("10.9.0.1", "10.0.3.20", 8080)],
                    [_viz_iface("eni-node", "10.0.3.4", ["sg-pods"], prefixes=["10.0.3.16/28"])],
                    [{"GroupId": "sg-pods", "IpPermissions": [_rule(8080, "10.0.0.0/8")]}])
        (conn,) = data["connections"]
        assert conn["eni"] == "eni-node" and conn["groups"] == ["sg-pods"] and conn["allowed_by"]

    def test_overlapping_vpcs_are_separate_connections(self):
        ifaces = [_viz_iface("eni-a", "10.0.1.5", ["sg-a"], vpc="vpc-a"),
                  _viz_iface("eni-b", "10.0.1.5", ["sg-b"], vpc="vpc-b")]
        data = _viz([_viz_flow("10.9.0.1", "10.0.1.5", 443, "eni-a"),
                     _viz_flow("10.9.0.1", "10.0.1.5", 443, "eni-b")], ifaces, [])
        assert sorted(c["eni"] for c in data["connections"]) == ["eni-a", "eni-b"]

    def test_overlapping_address_without_interface_id_is_not_guessed(self):
        ifaces = [_viz_iface("eni-a", "10.0.1.5", ["sg-a"], vpc="vpc-a"),
                  _viz_iface("eni-b", "10.0.1.5", ["sg-b"], vpc="vpc-b")]
        data = _viz([_viz_flow("10.9.0.1", "10.0.1.5", 443)], ifaces, [])
        (conn,) = data["connections"]
        assert conn["eni"] is None and conn["groups"] == []
        assert any("more than one VPC" in w for w in data["flow_log_check"]["warnings"])

    def test_sender_side_copy_is_dropped(self):
        data = _viz([_viz_flow("10.0.2.10", "10.0.1.20", 5432, "eni-app"),
                     _viz_flow("10.0.2.10", "10.0.1.20", 5432, "eni-db")],
                    [_viz_iface("eni-db", "10.0.1.20", ["sg-db"]), _viz_iface("eni-app", "10.0.2.10", ["sg-app"])],
                    [])
        (conn,) = data["connections"]
        assert conn["eni"] == "eni-db" and conn["accepted"]["records"] == 1


# --------------------------------------------------------------------------- #
# sg_diagnose: judged against the destination's own groups
# --------------------------------------------------------------------------- #

class TestSgDiagnose:
    SGS = [{"GroupId": "sg-db", "IpPermissions": [_rule(5432, "10.4.2.0/24")]},
           {"GroupId": "sg-api", "IpPermissions": [_rule(443, "10.0.0.0/8")]}]
    ENIS = [_x_eni("eni-db", "vpc-a", "10.4.1.20", "sg-db"), _x_eni("eni-api", "vpc-a", "10.4.2.10", "sg-api")]

    def test_a_source_allowed_elsewhere_is_still_reported_where_it_was_refused(self):
        """Regression: any rule in any group (here the API's 10/8 on 443)
        counted as cover, so the refusal on the database was hidden."""
        import sg_diagnose
        out = sg_diagnose.diagnose([_iflow("10.9.0.1", "10.4.1.20", 5432, "eni-db")], self.SGS, self.ENIS)
        (b,) = out["blocked"]
        assert (b["src"], b["eni"], b["groups"], b["dstport"]) == ("10.9.0.1", "eni-db", ["sg-db"], 5432)

    def test_reject_the_groups_admit_is_not_a_security_group_problem(self):
        import sg_diagnose
        out = sg_diagnose.diagnose([_iflow("10.4.2.10", "10.4.1.20", 5432, "eni-db")], self.SGS, self.ENIS)
        assert out["blocked"] == [] and out["allowed_by_groups"] == 1

    def test_manifest_marks_what_the_tightening_caused(self):
        import sg_diagnose
        manifest = {"groups": [{"group_id": "sg-db", "revoked": [_rule(5432, "10.0.0.0/8")]}]}
        flows = [_iflow("10.9.0.1", "10.4.1.20", 5432, "eni-db"),
                 _iflow("192.168.0.9", "10.4.1.20", 5432, "eni-db")]
        out = sg_diagnose.diagnose(flows, self.SGS, self.ENIS, manifest)
        assert [(b["src"], bool(b["caused_by"])) for b in out["blocked"]] == [
            ("10.9.0.1", True), ("192.168.0.9", False)]

    def test_unknown_and_public_and_sender_side_are_set_aside(self):
        import sg_diagnose
        out = sg_diagnose.diagnose([_iflow("10.9.0.1", "10.4.7.7", 5432, None),
                                    _iflow("8.8.8.8", "10.4.1.20", 5432, "eni-db"),
                                    _iflow("10.4.2.10", "10.9.9.9", 443, "eni-api")], self.SGS, self.ENIS)
        assert out["blocked"] == [] and out["unresolved"] == ["10.4.7.7"] and out["ignored"] == 2

    def test_a_reject_logged_by_a_deleted_interface_is_not_blamed_on_the_address_new_holder(self):
        """eni-db holds 10.4.1.20 now; the reject was logged by an interface since deleted. Blaming sg-db would
        print a command, and record a flow, that opens the wrong group."""
        import sg_diagnose
        out = sg_diagnose.diagnose([_iflow("10.9.0.1", "10.4.1.20", 5432, "eni-gone")], self.SGS, self.ENIS)
        assert out["blocked"] == [] and out["unresolved"] == ["10.4.1.20"]

    def test_extend_commands_cover_each_group_set_and_port(self):
        import sg_diagnose
        blocked = [{"groups": ["sg-db"], "dstport": 5432}, {"groups": ["sg-db"], "dstport": 5433},
                   {"groups": ["sg-api"], "dstport": 443}]
        assert sg_diagnose.extend_commands(blocked, "eu-west-1", 24, ["--log-group", "lg"]) == [
            "python sg_extend.py --region eu-west-1 --groups sg-api --hours 24 --log-group lg --ports 443",
            "python sg_extend.py --region eu-west-1 --groups sg-db --hours 24 --log-group lg --ports 5432,5433"]


# --------------------------------------------------------------------------- #
# Org reports: IPv6 and failures that must not read as clean
# --------------------------------------------------------------------------- #

class TestOrgReports:
    def test_ipv6_anywhere_is_as_public_as_ipv4_anywhere(self):
        import sg_ou_report
        assert sg_ou_report.classify_sg_rule("::/0", 22, 22) == "CRITICAL"
        assert sg_ou_report.classify_nacl_rule("::/0", None) == "HIGH"

    def test_transfer_server_open_on_ipv6_is_found(self):
        import sg_transfer_audit
        sgs = [{"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                   "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]
        assert sg_transfer_audit._open_to_world_ports(sgs, {(22, 22)}) == [(22, 22)]
        wide = lambda c: [{"IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                              "IpRanges": [{"CidrIp": c}]}]}]
        assert sg_transfer_audit._open_to_world_ports(wide("41.0.0.0/8"), {(22, 22)}) == [(22, 22)]
        assert sg_transfer_audit._open_to_world_ports(wide("41.0.0.0/17"), {(22, 22)}) == []

    def test_failed_and_unscanned_accounts_are_listed_and_fail_the_gate(self):
        import sg_ou_report
        accounts = [{"Id": "111", "Name": "a"}, {"Id": "222", "Name": "b"}, {"Id": "333", "Name": "c"}]
        errors = [{"account_id": "222", "region": None, "stage": "assume-role", "error": "denied"},
                  {"account_id": "333", "region": "eu-west-1", "stage": "network-acls", "error": "x"}]
        status = sg_ou_report.account_status(accounts, errors)
        assert status == {"111": "ok", "222": "failed", "333": "incomplete"}
        summary = sg_ou_report._aggregate_by_account([], accounts, status)
        assert {r["account_id"]: r["scan_status"] for r in summary} == status
        assert sg_ou_report.exit_code(summary, errors) == 2
        assert sg_ou_report.exit_code(summary, []) == 0

    def test_transfer_list_failure_is_an_error_not_an_empty_region(self):
        import botocore.exceptions
        import sg_transfer_audit

        class Paginator:
            def paginate(self):
                raise botocore.exceptions.ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "ListServers")

        class Client:
            def get_paginator(self, _name):
                return Paginator()

        class Session:
            def client(self, *_a, **_k):
                return Client()

        findings, errors = sg_transfer_audit._scan_region(Session(), "111", "a", "eu-west-1")
        assert findings == [] and errors and errors[0]["stage"] == "transfer"


def test_unreadable_s3_objects_fail_the_read_and_name_the_first():
    import datetime as dt
    import io

    import pytest

    import sg_tightener

    t = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    objs = [{"Key": f"k{i}.log", "LastModified": t} for i in range(20)]

    class S3:
        def get_paginator(self, name):
            return type("P", (), {"paginate": lambda self, **kw: [{"Contents": objs}]})()

        def get_object(self, Bucket, Key):
            if Key in ("k7.log", "k12.log"):
                raise OSError("AccessDenied" if Key == "k7.log" else "SlowDown")
            return {"Body": io.BytesIO(b"line\n")}

    with pytest.raises(RuntimeError, match=r"2 of 20 .* s3://b/k7\.log \(AccessDenied\): refusing"):
        list(sg_tightener.iter_s3_flow_log_lines(S3(), "b", "", t - dt.timedelta(hours=1), t + dt.timedelta(hours=1)))


_FLOW_LINE = b"2 123456789012 eni-0a 198.51.100.7 10.0.0.5 40000 443 6 1 60 1 2 ACCEPT OK\n"


class _OneBucket:
    """S3 holding ``objects`` (key: body, or an exception to raise), all written at _S3_TIME."""

    def __init__(self, objects: dict):
        self.objects, self.asked = objects, []

    def get_paginator(self, name):
        page = {"Contents": [{"Key": k, "LastModified": _S3_TIME} for k in self.objects]}
        return type("P", (), {"paginate": lambda self, **kw: [page]})()

    def get_object(self, Bucket, Key):
        import io

        self.asked.append(Key)
        if isinstance(self.objects[Key], Exception):
            raise self.objects[Key]
        return {"Body": io.BytesIO(self.objects[Key])}


def test_a_flow_to_a_range_of_ports_is_not_taken_for_one_to_its_first_port():
    exact = _flow("10.1.2.3", "10.9.0.1", 32768)
    ranged = {**exact, "dstport_to": 65535}
    assert sorted(map(str, sg_tightener._sorted_flows([ranged, exact, dict(exact)]))) == sorted(map(str, [exact, ranged]))


def test_sg_diagnose_adds_a_refused_client_to_a_list_that_holds_its_earlier_connection(tmp_path):
    """sg_review writes the protocol as a number and sg_diagnose as text: the two could not be sorted together."""
    import sg_diagnose

    seen = {"src": "10.1.2.3", "dst": "10.9.0.1", "dstport": 443, "protocol": 6, "interface": "eni-1"}
    path = tmp_path / "approved.json"
    path.write_text(json.dumps({"ips": ["10.1.2.3"], "flows": [seen]}), encoding="utf-8")
    refused = {**seen, "protocol": "6"}
    got = sg_diagnose.record_in_approved(str(path), [refused, {**refused, "interface": "eni-2"}])["flows"]
    assert [(f["interface"], str(f["protocol"])) for f in got] == [("eni-1", "6"), ("eni-2", "6")]


_S3_TIME = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)


def _sources_in_s3(s3) -> list[str]:
    """What the S3 reader makes of the bucket: the source addresses read from its objects."""
    hour = dt.timedelta(hours=1)
    ips: set = set()
    for _obj, lines in sg_tightener.iter_s3_flow_log_lines(s3, "b", "", _S3_TIME - hour, _S3_TIME + hour):
        ips |= sg_tightener.ips_from_flow_log_lines(lines, DEFAULT_LOG_FORMAT_FIELDS)
    return sorted(ips)


def test_a_rule_is_asked_once_for_a_port_however_many_flows_reached_it(monkeypatch):
    asked = []
    match = sg_tightener.flow_matches_rule
    monkeypatch.setattr(sg_tightener, "flow_matches_rule", lambda f, *key: asked.append(f) or match(f, *key))
    eni = {"NetworkInterfaceId": "eni-1", "PrivateIpAddress": "10.9.0.1", "VpcId": "vpc-1", "InterfaceType": "interface",
           "Status": "in-use", "Groups": [{"GroupId": "sg-1"}]}
    flows = [{"src": f"10.1.{i // 200}.{i % 200 + 1}", "dst": "10.9.0.1", "dstport": 443, "protocol": "6", "interface": "eni-1"}
             for i in range(1000)]
    plan = build_plan([{"GroupId": "sg-1", "GroupName": "a", "VpcId": "vpc-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}],
        [f["src"] for f in flows], flows=flows, interfaces=[eni])
    assert plan["groups"][0]["authorise"]
    assert len(asked) == 1, f"asked {len(asked)} times"


def _analyse_s3(monkeypatch, tmp_path, flow_log: dict, objects: dict, **cfg) -> dict:
    """approved.json as ``analyse`` writes it for a bucket holding ``objects`` (key: body, or an exception to
    raise), with ``flow_log`` the one flow log delivering there and two groups, sg-1 in vpc-1 and sg-2 in vpc-2."""
    import io
    import json

    recent = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    flow_log = {"FlowLogId": "fl-0one", "ResourceId": "vpc-1", "LogDestinationType": "s3",
                "LogDestination": "arn:aws:s3:::b/p", "FlowLogStatus": "ACTIVE", "TrafficType": "ALL", **flow_log}  # fmt: skip
    pages = {"describe_flow_logs": [{"FlowLogs": [flow_log]}],
             "describe_security_groups": [{"SecurityGroups": [_vpc_group("sg-1", "vpc-1"), _vpc_group("sg-2", "vpc-2")]}],
             "list_objects_v2": [{"Contents": [{"Key": k, "LastModified": recent} for k in objects]}]}  # fmt: skip

    class Client:
        def get_paginator(self, name):
            found = pages.get(name, [{}])  # no interfaces, no endpoint services, no VPCs
            return type("P", (), {"paginate": lambda self, **kw: found})()

        def get_object(self, Bucket, Key):
            if isinstance(objects[Key], Exception):
                raise objects[Key]
            return {"Body": io.BytesIO(objects[Key])}

    monkeypatch.setattr(sg_tightener, "_client", lambda service, region=None: Client())
    out = tmp_path / "approved.json"
    sg_tightener.run_analyse(sg_tightener.AnalyseConfig(
        region="eu-west-1", days=1, log_group=None, s3_bucket="b", s3_prefix="p", out_path=str(out), **cfg))
    return json.loads(out.read_text(encoding="utf-8"))


def test_text_in_a_bucket_whose_only_flow_log_writes_parquet_tightens_no_group(monkeypatch, tmp_path):
    """The text read was written by no flow log found here, so analyse records that nothing is covered and plan
    holds every group back. Before, the Parquet flow log's VPC counted as covered by text it never wrote."""
    approved = _analyse_s3(monkeypatch, tmp_path, {"DestinationOptions": {"FileFormat": "parquet"}}, {"p/x.log": _FLOW_LINE})
    assert approved["ips"] == ["198.51.100.7"] and approved["flow_log_check"]["resources"] == []
    assert not any("keeps its records" in w for w in approved["flow_log_check"]["warnings"]), "a bucket has no retention to ask"
    plan = sg_tightener.plan_from_approved(approved, "eu-west-1")
    assert plan["groups"] == [] and sorted(g["group_id"] for g in plan["skipped_groups"]) == ["sg-1", "sg-2"]


@pytest.mark.parametrize("fmt, lines", [
    ({}, _FLOW_LINE + b"2 111122223333 eni-0quiet - - - - - - - 1790000000 1790000060 - NODATA\nversion account-id interface-id\n"),
    ({"LogFormat": "${srcaddr} ${interface-id} ${action}"}, b"10.0.0.9 eni-0a ACCEPT\n- eni-0quiet -\nsrcaddr interface-id action\n"),
], ids=["flows", "sources-only"])
def test_an_analysis_of_a_bucket_records_every_interface_with_a_record_of_any_kind(monkeypatch, tmp_path, fmt, lines):
    out = _analyse_s3(monkeypatch, tmp_path, fmt, {"p/x.log": lines})
    assert out["interfaces_logged"] == ["eni-0a", "eni-0quiet"] and ("flows" in out) is not bool(fmt)


def _read_s3(s3, allow: int) -> tuple[list[str], list[str]]:
    """The sources read from the bucket with ``allow`` objects allowed unread, and the keys left unread."""
    hour, ips, unread = dt.timedelta(hours=1), set(), []
    for _obj, lines in sg_tightener.iter_s3_flow_log_lines(s3, "b", "", _S3_TIME - hour, _S3_TIME + hour, allow, unread):
        ips |= sg_tightener.ips_from_flow_log_lines(lines, DEFAULT_LOG_FORMAT_FIELDS)
    return sorted(ips), unread


def test_allow_unreadable_goes_on_without_up_to_that_many_objects_and_names_them(caplog):
    s3 = _OneBucket({"a.log.gz": OSError("AccessDenied"), "x.log": _FLOW_LINE, "b.log": b"\x00" * 8})
    with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
        assert _read_s3(s3, 2) == (["198.51.100.7"], ["a.log.gz", "b.log"])
    assert "going on without 2 of 3 S3 flow-log objects (--allow-unreadable 2)" in caplog.text
    assert _read_s3(s3, 3)[1] == ["a.log.gz", "b.log"]
    hour = dt.timedelta(hours=1)  # a caller that keeps no record still reads
    assert len(list(sg_tightener.iter_s3_flow_log_lines(s3, "b", "", _S3_TIME - hour, _S3_TIME + hour, 2))) == 1

    caplog.clear()
    with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
        assert _read_s3(_OneBucket({"x.log": _FLOW_LINE}), 2) == (["198.51.100.7"], [])
    assert "going on without" not in caplog.text, "nothing was left unread"


@pytest.mark.parametrize("allow, told", [
    (1, r"\(--allow-unreadable 1 allows fewer\.\)$"),
    (0, r"and no flow log with it\.$"),  # the flag was not given: it is not named
], ids=["one-allowed", "none-allowed"])  # fmt: skip
def test_more_unreadable_objects_than_allowed_still_fail_the_read(allow, told):
    s3 = _OneBucket({"a.log.gz": OSError("AccessDenied"), "x.log": _FLOW_LINE, "b.log": b"\x00" * 8})
    unread: list = []
    hour = dt.timedelta(hours=1)
    with pytest.raises(RuntimeError, match=rf"^2 of 3 .* s3://b/a\.log\.gz \(AccessDenied\): refusing.*{told}"):
        list(sg_tightener.iter_s3_flow_log_lines(s3, "b", "", _S3_TIME - hour, _S3_TIME + hour, allow, unread))
    assert unread == [], "a read that failed left nothing to record"


def test_a_bucket_is_read_holding_each_flow_once(monkeypatch):
    alive = most = 0

    class Row(dict):  # counts the rows alive at one time
        def __init__(self, entry):
            nonlocal alive, most
            super().__init__(entry)
            alive += 1
            most = max(most, alive)

        def __del__(self):
            nonlocal alive
            alive -= 1

    entry = sg_tightener._flow_entry
    monkeypatch.setattr(sg_tightener, "_flow_entry", lambda *a: Row(entry(*a)))
    line = _FLOW_LINE.replace(b"\n", b" ingress\n")
    others = [line.replace(*x) for x in (
        (b"198.51.100.7", b"198.51.100.8"), (b"eni-0a", b"eni-0b"), (b"10.0.0.5", b"10.0.0.6"), (b" 443 6 ", b" 444 6 "), (b" 443 6 ", b" 443 17 "))]
    sent = _FLOW_LINE.replace(b"198.51.100.7 10.0.0.5", b"10.0.0.5 198.51.100.9").replace(b"\n", b" egress\n")  # no client
    monkeypatch.setattr(sg_tightener, "_client", lambda *a: _OneBucket({"a.log": line * 500, "b.log": b"".join(others) * 100 + sent}))
    monkeypatch.setattr(AnalyseConfig, "window", lambda self: (_S3_TIME, _S3_TIME))
    cfg = AnalyseConfig(region="eu-west-1", days=1, log_group=None, s3_bucket="b", s3_prefix="", out_path="x")
    flows = sg_tightener._analyse_flows_from_s3(cfg, [*DEFAULT_LOG_FORMAT_FIELDS, "flow-direction"])
    assert [tuple(f.values()) for f in flows] == [  # one for each that differs in one thing
        ("198.51.100.7", "10.0.0.5", 443, "17", "eni-0a"), ("198.51.100.7", "10.0.0.5", 443, "6", "eni-0a"),
        ("198.51.100.7", "10.0.0.5", 443, "6", "eni-0b"), ("198.51.100.7", "10.0.0.5", 444, "6", "eni-0a"),
        ("198.51.100.7", "10.0.0.6", 443, "6", "eni-0a"), ("198.51.100.8", "10.0.0.5", 443, "6", "eni-0a")]
    assert most <= 10, f"{most} rows were held for six flows"


def test_allow_unreadable_never_lets_a_parquet_object_pass():
    s3 = _OneBucket({"x.log": _FLOW_LINE, "y.parquet": b"PAR1\x15\x04\x15\xc8\x01PAR1"})
    with pytest.raises(RuntimeError, match=r"^s3://b/y\.parquet is a Parquet file"):
        _read_s3(s3, 5)


def test_objects_analyse_went_on_without_are_named_in_approved_json_and_in_the_plan(monkeypatch, tmp_path, caplog):
    """Whoever plans from the file and whoever applies the plan see that evidence is missing, and which objects."""
    objects = {"p/x.log": _FLOW_LINE, "p/bad.log.gz": OSError("AccessDenied")}
    with pytest.raises(RuntimeError, match="1 of 2 S3 flow-log objects could not be read"):
        _analyse_s3(monkeypatch, tmp_path, {}, objects)  # not asked for: the read stops, as before

    approved = _analyse_s3(monkeypatch, tmp_path, {}, objects, allow_unreadable=1)
    assert approved["ips"] == ["198.51.100.7"]
    assert approved["unread_objects"] == ["p/bad.log.gz"]
    with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
        plan = sg_tightener.plan_from_approved(approved, "eu-west-1")
    assert plan["unread_objects"] == ["p/bad.log.gz"]
    assert "approved.json was built without 1 S3 flow-log object(s) that could not be read" in caplog.text
    assert "The first: p/bad.log.gz" in caplog.text
    old = {k: v for k, v in approved.items() if k != "flows"}  # planned per rule: the same record, the same warning
    caplog.clear()
    with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
        assert sg_tightener.plan_from_approved(old, "eu-west-1")["unread_objects"] == ["p/bad.log.gz"]
    assert "approved.json was built without 1 S3 flow-log object(s)" in caplog.text

    # a log format with no destination: analyse reads addresses only, through its other S3 read
    short = _analyse_s3(monkeypatch, tmp_path, {"LogFormat": "${version} ${srcaddr} ${action}"},
                        {"p/z.gz": OSError(), "p/x.log": b"2 198.51.100.7 ACCEPT\n", "p/bad.log.gz": OSError("AccessDenied")},
                        allow_unreadable=2)  # fmt: skip
    assert (short["ips"], short["unread_objects"]) == (["198.51.100.7"], ["p/bad.log.gz", "p/z.gz"]) and "flows" not in short

    whole = _analyse_s3(monkeypatch, tmp_path, {}, {"p/x.log": _FLOW_LINE}, allow_unreadable=1)
    assert "unread_objects" not in whole, "nothing was left unread, so the file is as it always was"
    caplog.clear()
    with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
        assert sg_tightener.plan_from_approved(whole, "eu-west-1")["unread_objects"] == []
    assert "could not be read" not in caplog.text


def test_analyse_takes_allow_unreadable_from_the_command_line_and_refuses_a_negative(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(sg_tightener, "use_profile", lambda profile: None)
    monkeypatch.setattr(sg_tightener, "run_analyse", seen.append)
    base = ["analyse", "--region", "eu-west-1", "--s3-bucket", "b"]
    for given in ([], ["--allow-unreadable", "3"], ["--allow-unreadable", "0"]):
        assert sg_tightener.main(base + given) == 0
    assert [cfg.allow_unreadable for cfg in seen] == [0, 3, 0]
    for bad in ("-1", "many", "1.5", ""):
        with pytest.raises(SystemExit):
            sg_tightener.main([*base, "--allow-unreadable", bad])
        assert "--allow-unreadable: must be a whole number, 0 or more" in capsys.readouterr().err
    # a log group has no objects: the flag would be taken for something it is not
    logs = ["analyse", "--region", "eu-west-1", "--log-group", "g", "--allow-unreadable"]
    assert sg_tightener.main([*logs, "1"]) == 2 and sg_tightener.main([*logs, "0"]) == 0
    assert sg_tightener.main([*logs, "1", "--s3-bucket", "b"]) == 2, "the log group is what gets read"
    assert sg_tightener.main(["analyse", "--region", "eu-west-1", "--allow-unreadable", "1"]) == 2
    assert [cfg.allow_unreadable for cfg in seen] == [0, 3, 0, 0], "and nothing was read where it was refused"


def test_a_missing_login_is_one_line_and_no_traceback_from_the_command_line(monkeypatch, caplog):
    from botocore.exceptions import NoCredentialsError

    def not_logged_in(cfg):
        raise NoCredentialsError()

    monkeypatch.setattr(sg_tightener, "use_profile", lambda profile: None)
    monkeypatch.setattr(sg_tightener, "run_analyse", not_logged_in)
    with caplog.at_level("ERROR", logger=sg_tightener.LOG.name):
        assert sg_tightener.main(["analyse", "--region", "eu-west-1", "--s3-bucket", "b"]) == 1
    assert "aws sso login" in caplog.text


def test_apply_says_before_it_asks_that_the_plan_was_built_without_some_objects(monkeypatch, tmp_path, caplog):
    import json

    order = []
    monkeypatch.setattr(sg_tightener, "use_profile", lambda profile: None)
    monkeypatch.setattr(sg_tightener, "check_integrity", lambda *a, **k: None)
    monkeypatch.setattr(sg_tightener, "_confirm", lambda what: order.append("asked"))
    monkeypatch.setattr(sg_tightener, "apply_plan", lambda *a, **k: order.append("applied"))
    path = tmp_path / "plan.json"
    for unread, said in ((["p/bad.log.gz", "p/worse.log.gz"], True), ([], False)):
        path.write_text(json.dumps({"region": "eu-west-1", "groups": [], "unread_objects": unread}), encoding="utf-8")
        caplog.clear()
        orig = sg_tightener.warn_unread
        monkeypatch.setattr(sg_tightener, "warn_unread", lambda *a: order.append("warned") or orig(*a))
        with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
            assert sg_tightener.main(["apply", "--plan", str(path)]) == 0
        monkeypatch.setattr(sg_tightener, "warn_unread", orig)
        assert order[-3:] == ["warned", "asked", "applied"]
        assert ("this plan was built without 2 S3 flow-log object(s)" in caplog.text) is said
        assert ("The first: p/bad.log.gz. See" in caplog.text) is said


def test_sg_compact_apply_gives_the_same_warning_for_a_plan_sg_tightener_made(monkeypatch, tmp_path, caplog):
    import json

    import sg_compact

    order = []
    monkeypatch.setattr(sg_compact, "check_integrity", lambda *a, **k: None)
    monkeypatch.setattr(sg_compact, "_confirm", lambda what: order.append((what, caplog.text.count("built without 1 S3"))))
    monkeypatch.setattr(sg_compact, "apply_plan", lambda *a, **k: order.append("applied"))
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps({"region": "eu-west-1", "groups": [], "unread_objects": ["p/bad.log.gz"]}), encoding="utf-8")
    with caplog.at_level("WARNING", logger=sg_tightener.LOG.name):
        assert sg_compact.main(["apply", "--plan", str(path)]) == 0
    assert order == [("apply this compaction plan", 1), "applied"], "warned once, before it asked"


@pytest.mark.parametrize("key, pack", [
    ("x.log", bytes),
    ("x.log.gz", gzip.compress),
    ("x.log", gzip.compress),  # gzip is told by its first bytes, not only by the key
    ("x.log.gz", lambda b: gzip.compress(b[:40]) + gzip.compress(b[40:])),  # several gzip members
    ("x.log", lambda b: b + b"x PAR1 x\nPAR1"),  # Parquet is told by its first bytes, nothing else
], ids=["plain", "gzip", "gzip-without-gz-key", "gzip-members", "text-holding-the-parquet-mark"])  # fmt: skip
def test_s3_flow_log_text_is_read_plain_or_gzipped_whatever_its_key_ends_in(key, pack):
    assert _sources_in_s3(_OneBucket({key: pack(_FLOW_LINE)})) == ["198.51.100.7"]


def test_an_empty_s3_object_holds_no_flows_and_is_no_error():
    assert _sources_in_s3(_OneBucket({"AWSLogs/": b"", "e.log.gz": b"", "x.log": _FLOW_LINE})) == ["198.51.100.7"]


@pytest.mark.parametrize("key, body, why", [
    ("x.log", b"\x89PNG\r\n\x1a\n\xff\xfe" + _FLOW_LINE, "utf-8"),
    ("x.log", _FLOW_LINE + b"caf\xe9\n", "utf-8"),  # a byte that is not UTF-8 is an error, not dropped
    ("x.log.gz", gzip.compress(_FLOW_LINE)[:-12], "end-of-stream marker"),  # cut short
    ("x.log.gz", _FLOW_LINE, "[Nn]ot a gzipped file"),  # AWS names text flow logs .log.gz: one not gzip is damaged
    ("x.log.gz", b"\x00" * 64, "[Nn]ot a gzipped file"),
    ("x.log", b"\x00" * 64, "NUL bytes"),  # zero-filled: every byte is valid UTF-8
    ("x.log", _FLOW_LINE.decode().encode("utf-16-le"), "NUL bytes"),
    ("x.log", OSError(), "OSError"),  # an error with no text is named by its kind
], ids=["binary", "one-bad-byte", "gzip-cut-short", "text-under-gz-key", "zeros-under-gz-key", "zeros", "utf-16",
        "error-without-text"])  # fmt: skip
def test_an_s3_object_that_is_not_flow_log_text_fails_the_read_and_is_not_read_as_no_traffic(key, body, why):
    s3 = _OneBucket({key: body, "later.log": OSError("a later object's reason")})
    told = rf"2 of 2 .* s3://b/{re.escape(key)} \(.*{why}.*\): refusing.*removes the traffic.*and no flow log with it"
    with pytest.raises(RuntimeError, match=told):
        _sources_in_s3(s3)
    assert s3.asked == [key, "later.log"], "every object is tried, to count what is missing"


@pytest.mark.parametrize("key, body", [
    ("x.log.parquet", b"PAR1\x15\x04\x15\xc8\x01" + _FLOW_LINE + b"PAR1"),
    ("x.log", b"PAR1 every byte of it plain ASCII PAR1"),  # told by its first bytes: it would pass as text
    ("x.log.gz", gzip.compress(b"PAR1\x15\x04\x15\xc8\x01PAR1")),
    ("x.parquet", b"PAR1\x15\x04\x15\xc8\x00\x00"),  # cut short, so no mark at its end, and NUL bytes as Parquet has
], ids=["parquet", "ascii-under-a-text-key", "gzipped", "cut-short"])  # fmt: skip
def test_a_parquet_s3_object_stops_the_read_at_once_and_is_not_read_as_no_traffic(key, body):
    s3 = _OneBucket({"first.log": _FLOW_LINE, key: body, "later.log": _FLOW_LINE})
    told = rf"^s3://b/{re.escape(key)} is a Parquet file.*only by the console or sg_review, when.*Hive.*Athena.*flow-logs-s3\.md.*leaves out the traffic it logged"
    with pytest.raises(RuntimeError, match=told):
        _sources_in_s3(s3)
    assert s3.asked == ["first.log", key], "nothing after it is downloaded"


class TestGroupsOnNoInterface:
    """A group no interface carries can receive no traffic, so the flow log says nothing about its rules: it is
    held back as the console holds it back, not emptied."""

    SGS = [_group("sg-on", _rule(443, "10.0.0.0/8")), _group("sg-off", _rule(443, "10.0.0.0/8"))]
    ENIS = [_eni("10.9.9.9", "sg-on")]
    FLOWS = [_flow("10.1.2.3", "10.9.9.9", 443)]

    def test_it_is_skipped_with_the_reason_and_the_attached_group_is_planned(self):
        plan = build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=self.ENIS)
        assert [g["group_id"] for g in plan["groups"]] == ["sg-on"]
        assert _granted(plan, "sg-on") == {(443, "10.1.2.3/32")}
        assert plan["skipped_groups"] == [{"group_id": "sg-off", "group_name": "sg-off",
                                           "reason": sg_tightener.NO_INTERFACE_REASON}]
        assert plan["skipped_groups"][0]["reason"].startswith("on no network interface: no traffic can reach it")

    def test_evidence_tied_to_no_interface_does_not_plan_it_either(self):
        plan = build_plan(self.SGS, ["10.1.2.3", "10.7.7.7"], interfaces=self.ENIS,
                          flows=[*self.FLOWS, _flow("10.7.7.7", "10.200.0.1", 443)])  # to an interface now gone
        assert [g["group_id"] for g in plan["groups"]] == ["sg-on"]
        assert [g["group_id"] for g in plan["skipped_groups"]] == ["sg-off"]

    def test_an_empty_interface_list_holds_every_group_back(self):
        plan = build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=[])
        assert plan["groups"] == [] and [g["group_id"] for g in plan["skipped_groups"]] == ["sg-on", "sg-off"]

    def test_without_interfaces_nothing_is_known_so_nothing_is_held_back(self):
        plan = build_plan(self.SGS, ["10.1.2.3"])
        assert [g["group_id"] for g in plan["groups"]] == ["sg-on", "sg-off"] and plan["skipped_groups"] == []

    def test_the_callers_reason_is_kept(self):
        plan = build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=self.ENIS, skip={"sg-off": "not logged"})
        assert [g["reason"] for g in plan["skipped_groups"]] == ["not logged"]

    def test_the_callers_skip_is_not_changed(self):
        skip = {"sg-on": "not logged"}
        build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=self.ENIS, skip=skip)
        assert skip == {"sg-on": "not logged"}

    def test_a_group_with_no_eligible_rule_is_not_listed(self):
        sgs = [*self.SGS, _group("sg-tight", _rule(443, "10.1.2.0/24"))]
        plan = build_plan(sgs, ["10.1.2.3"], flows=self.FLOWS, interfaces=self.ENIS)
        assert [g["group_id"] for g in plan["skipped_groups"]] == ["sg-off"]

    @pytest.mark.parametrize("flows", [None, FLOWS], ids=["approved-v1", "approved-v2"])
    def test_plan_from_approved_holds_it_back_for_either_approved_format(self, monkeypatch, flows):
        monkeypatch.setattr(sg_tightener, "_list_security_groups", lambda region: self.SGS)
        monkeypatch.setattr(sg_tightener, "_list_network_interfaces", lambda region: self.ENIS)
        monkeypatch.setattr(sg_tightener, "_list_privatelink_services", lambda region: ([], []))
        monkeypatch.setattr(sg_tightener, "_list_vpc_ipv6", lambda region: [])
        approved = {"ips": ["10.1.2.3"], "flow_log_check": {"resources": ["vpc-1"]}}
        if flows is not None:
            approved["flows"] = flows
        plan = sg_tightener.plan_from_approved(approved, "eu-west-1")
        assert [g["group_id"] for g in plan["groups"]] == ["sg-on"]
        assert [(g["group_id"], g["reason"]) for g in plan["skipped_groups"]] == [("sg-off", sg_tightener.NO_INTERFACE_REASON)]


class TestAnalyseCountsOnlyTheDaysTheLogGroupHolds:
    """A log group that keeps 7 days, read with --days 30, holds 7: approved.json must not claim 30."""

    @staticmethod
    def _analyse(monkeypatch, tmp_path, days=30, talks=None, **group):
        """approved.json from a log group with one client a day (10.1.0.<days ago>) for the last 30 days."""
        now = int(dt.datetime.now(UTC).timestamp())
        records = [{"src": f"10.1.0.{d}", "dst": "10.0.0.10", "srcport": 40000, "dstport": 5432, "protocol": "6",
                    "packets": 1, "bytes": 60, "start": now - d * 86400 - 3600, "end": now, "action": "ACCEPT",
                    "interface": "eni-db"} for d in (range(30) if talks is None else talks)]
        logs = group.pop("logs", FakeLogs)(records, RECOMMENDED_FIELDS, **group)
        monkeypatch.setattr(sg_tightener, "_client", lambda service, region=None: logs)
        monkeypatch.setattr(sg_tightener, "preflight_flow_logs", lambda cfg: sg_tightener.FlowLogCheck(
            fields=RECOMMENDED_FIELDS, warnings=["one from the preflight"], errors=[], verified=True, resources=["vpc-1"]))
        out = sg_tightener.run_analyse(AnalyseConfig(region="eu-west-1", days=days, log_group="flow", s3_bucket=None,
                                                     s3_prefix=None, out_path=str(tmp_path / "approved.json")))
        assert out["flow_log_check"]["warnings"][0] == "one from the preflight"
        return out, out["flow_log_check"]["warnings"][1:], logs

    def test_retention_shorter_than_the_window_gives_the_days_kept_and_a_warning(self, monkeypatch, tmp_path, caplog):
        out, warnings, _ = self._analyse(monkeypatch, tmp_path, retention_days=7)
        assert out["days"] == 7 and len(out["ips"]) == 7
        assert len(warnings) == 1 and "7 whole days of the 30" in warnings[0] and "keeps 7 days" in warnings[0]
        assert warnings[0] in caplog.text

    def test_a_group_created_inside_the_window_gives_the_days_since(self, monkeypatch, tmp_path):
        created = dt.datetime.now(UTC).timestamp() - 3.5 * 86400
        out, warnings, _ = self._analyse(monkeypatch, tmp_path, created=created, retention_days=14)
        assert out["days"] == 3 and len(out["ips"]) == 4
        assert len(warnings) == 1 and "3 whole days of the 30" in warnings[0] and "created" in warnings[0]

    @pytest.mark.parametrize("group", [{}, {"retention_days": 30}, {"retention_days": 90}],
                             ids=["kept-for-good", "as-long-as-the-window", "longer"])
    def test_a_group_that_holds_the_window_gives_every_day_and_no_warning(self, monkeypatch, tmp_path, group):
        out, warnings, _ = self._analyse(monkeypatch, tmp_path, **group)
        assert out["days"] == 30 and len(out["ips"]) == 30 and warnings == []

    def test_quiet_days_inside_the_retention_still_count(self, monkeypatch, tmp_path):
        out, _, _ = self._analyse(monkeypatch, tmp_path, retention_days=7, talks=[0])
        assert out["days"] == 7 and out["ips"] == ["10.1.0.0"]

    def test_a_full_answer_is_split_without_asking_for_time_the_group_does_not_hold(self, monkeypatch, tmp_path):
        """The older half of a 30-day window ends before a 7-day group's oldest record: AWS refuses that query."""
        monkeypatch.setattr(sg_tightener, "INSIGHTS_ROW_LIMIT", 5)
        out, _, logs = self._analyse(monkeypatch, tmp_path, retention_days=7)
        assert len(out["ips"]) == 7 and len(logs.queries) > 1

    @pytest.mark.parametrize("answer", [ConnectionError("AccessDenied"), {"logGroups": [{"logGroupName": "flow-2"}]}],
                             ids=["refused", "only-a-longer-name"])
    def test_retention_that_cannot_be_read_is_said_and_the_days_asked_for_are_kept(self, monkeypatch, tmp_path, answer):
        class Logs(FakeLogs):
            def describe_log_groups(self, **_):
                if isinstance(answer, Exception):
                    raise answer
                return answer

        out, warnings, _ = self._analyse(monkeypatch, tmp_path, logs=Logs)
        assert out["days"] == 30 and len(warnings) == 1
        assert "logs:DescribeLogGroups" in warnings[0] and "may hold fewer than 30 days" in warnings[0]


class TestGroupsOnInterfacesAttachedToNothing:
    """An interface attached to nothing (Status available) can receive no traffic either: a group whose
    interfaces are all like that, and saw none, is held back, as a group on no interface is."""

    SGS = [_group("sg-on", _rule(443, "10.0.0.0/8")), _group("sg-old", _rule(443, "10.0.0.0/8"))]
    ON = {**_eni("10.9.9.9", "sg-on"), "Status": "in-use"}
    FLOWS = [_flow("10.1.2.3", "10.9.9.9", 443)]

    def _plan(self, *enis):
        return build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=[self.ON, *enis])

    def test_it_is_skipped_with_its_own_reason(self):
        plan = self._plan({**_eni("10.0.0.12", "sg-old"), "Status": "available"},
                          {**_eni("10.0.0.13", "sg-old"), "Status": "available"})
        assert [g["group_id"] for g in plan["groups"]] == ["sg-on"]
        assert plan["skipped_groups"] == [{"group_id": "sg-old", "group_name": "sg-old",
                                           "reason": sg_tightener.UNATTACHED_REASON}]
        assert plan["skipped_groups"][0]["reason"].startswith("only on network interfaces attached to nothing")

    @pytest.mark.parametrize("status", ["in-use", "attaching", "detaching", None])
    def test_one_interface_that_is_not_available_is_enough_to_plan_it(self, status):
        other = _eni("10.0.0.13", "sg-old") if status is None else {**_eni("10.0.0.13", "sg-old"), "Status": status}
        plan = self._plan({**_eni("10.0.0.12", "sg-old"), "Status": "available"}, other)
        assert [g["group_id"] for g in plan["groups"]] == ["sg-on", "sg-old"] and plan["skipped_groups"] == []

    def test_one_detached_since_its_traffic_was_logged_is_still_planned_on_it(self):
        old = {**_eni("10.0.0.12", "sg-old"), "Status": "available"}
        plan = build_plan(self.SGS, ["10.1.2.3", "10.1.2.4"], interfaces=[self.ON, old],
                          flows=[*self.FLOWS, _flow("10.1.2.4", "10.0.0.12", 443)])
        assert _granted(plan, "sg-old") == {(443, "10.1.2.4/32")} and plan["skipped_groups"] == []

    def test_a_group_on_no_interface_keeps_its_own_reason(self):
        assert [g["reason"] for g in self._plan()["skipped_groups"]] == [sg_tightener.NO_INTERFACE_REASON]


class TestGroupsOnInterfacesThatLoggedNothing:
    """The interface of a stopped instance is in-use, but writes no record at all, not even the NODATA of a quiet
    one: a group with only such interfaces is held back, as nothing could reach it."""

    SGS = [_group("sg-on", _rule(443, "10.0.0.0/8")), _group("sg-off", _rule(443, "10.0.0.0/8"))]
    ON, OFF, OFF2 = ({**_eni(ip, gid), "NetworkInterfaceId": eni, "Status": "in-use"} for ip, gid, eni in (
        ("10.9.9.9", "sg-on", "eni-0a"), ("10.0.0.12", "sg-off", "eni-0b"), ("10.0.0.13", "sg-off", "eni-0c")))  # fmt: skip
    FLOWS = [_flow("10.1.2.3", "10.9.9.9", 443)]

    def _plan(self, logged, *enis, flows=()):
        plan = build_plan(self.SGS, ["10.1.2.3"], flows=[*self.FLOWS, *flows], logged=logged,
                          interfaces=[self.ON, *(enis or (self.OFF, self.OFF2))])  # fmt: skip
        return [g["group_id"] for g in plan["groups"]], {g["group_id"]: g["reason"] for g in plan["skipped_groups"]}

    def test_it_is_skipped_with_its_own_reason(self):
        assert self._plan(["eni-0a"]) == (["sg-on"], {"sg-off": sg_tightener.SILENT_REASON})
        assert "no flow-log record at all" in sg_tightener.SILENT_REASON

    def test_one_interface_with_a_record_is_enough_to_plan_it_traffic_or_not(self):
        assert self._plan(["eni-0a", "eni-0c"]) == (["sg-on", "sg-off"], {})

    def test_an_approved_json_that_does_not_say_plans_it_as_before(self):
        assert self._plan(None) == (["sg-on", "sg-off"], {})

    def test_one_flow_added_to_approved_json_does_not_plan_it(self):
        """sg_diagnose adds the source it found: planned on that alone, the group would lose its other rules."""
        assert self._plan(["eni-0a"], flows=[_flow("10.1.2.3", "10.0.0.12", 443)]) == (
            ["sg-on"], {"sg-off": sg_tightener.SILENT_REASON})  # fmt: skip

    def test_a_group_detached_since_its_traffic_was_logged_is_still_planned_on_it(self):
        off = {**self.OFF, "Status": "available"}
        assert self._plan(["eni-0a"], off, flows=[_flow("10.1.2.3", "10.0.0.12", 443)]) == (["sg-on", "sg-off"], {})

    def test_a_record_of_an_interface_detached_since_does_not_speak_for_a_stopped_instance(self):
        assert self._plan(["eni-0a", "eni-0b"], {**self.OFF, "Status": "available"}, self.OFF2) == (
            ["sg-on"], {"sg-off": sg_tightener.SILENT_REASON})  # fmt: skip

    def test_an_interface_attached_to_nothing_keeps_its_own_reason(self):
        assert self._plan(["eni-0a"], {**self.OFF, "Status": "available"})[1] == {"sg-off": sg_tightener.UNATTACHED_REASON}

    @pytest.mark.parametrize("flows", [None, FLOWS], ids=["approved-v1", "approved-v2"])
    @pytest.mark.parametrize("logged, skipped", [({"interfaces_logged": ["eni-0a"]}, ["sg-off"]), ({}, [])], ids=["said", "not-said"])
    def test_plan_reads_it_from_either_approved_format(self, monkeypatch, flows, logged, skipped):
        monkeypatch.setattr(sg_tightener, "_list_security_groups", lambda region: self.SGS)
        monkeypatch.setattr(sg_tightener, "_list_network_interfaces", lambda region: [self.ON, self.OFF])
        monkeypatch.setattr(sg_tightener, "_list_privatelink_services", lambda region: ([], []))
        monkeypatch.setattr(sg_tightener, "_list_vpc_ipv6", lambda region: [])
        approved = {"ips": ["10.1.2.3"], "flow_log_check": {"resources": ["vpc-1"]}, **logged,
                    **({} if flows is None else {"flows": flows})}  # fmt: skip
        plan = sg_tightener.plan_from_approved(approved, "eu-west-1")
        assert [g["group_id"] for g in plan["skipped_groups"]] == skipped


class TestAnalyseRecordsWhichInterfacesLoggedAnything:
    @staticmethod
    def _analyse(monkeypatch, tmp_path, logs, fields=RECOMMENDED_FIELDS):
        monkeypatch.setattr(sg_tightener, "_client", lambda service, region=None: logs)
        monkeypatch.setattr(sg_tightener, "preflight_flow_logs", lambda cfg: sg_tightener.FlowLogCheck(
            fields=fields, warnings=[], errors=[], verified=True, resources=["vpc-1"]))  # fmt: skip
        return sg_tightener.run_analyse(AnalyseConfig(region="eu-west-1", days=2, log_group="flow", s3_bucket=None,
                                                      s3_prefix=None, out_path=str(tmp_path / "approved.json")))  # fmt: skip

    @staticmethod
    def _records(**days_ago):
        now = int(dt.datetime.now(UTC).timestamp())
        return [{"src": "10.1.0.1", "dst": "10.0.0.10", "srcport": 40000, "dstport": 5432, "protocol": "6", "packets": 1,
                 "bytes": 60, "start": now - int(d * 86400), "end": now, "action": "ACCEPT", "interface": f"eni-{eni}"}
                for eni, d in days_ago.items()]  # fmt: skip

    def test_a_quiet_one_counts_and_one_that_stopped_before_the_window_does_not(self, monkeypatch, tmp_path):
        logs = FakeLogs(self._records(busy=0.1, stopped_inside=1.9, stopped_before=2.1, long_gone=3), RECOMMENDED_FIELDS,
                        quiet=["eni-quiet"])  # fmt: skip
        out = self._analyse(monkeypatch, tmp_path, logs)
        assert out["interfaces_logged"] == ["eni-busy", "eni-quiet", "eni-stopped_inside"]
        assert out["flow_log_check"]["warnings"] == [] and len(logs.queries) == 1, "no second scan of the log is billed"
        assert logs.stream_pages == 3, "a group keeps the stream of every interface it ever had: only the fresh are listed"

    def test_an_interface_with_a_flow_counts_though_its_stream_lags(self, monkeypatch, tmp_path):
        logs = FakeLogs(self._records(busy=0.1), RECOMMENDED_FIELDS)
        logs.paginate = lambda **_: [{"logStreams": [{"logStreamName": "eni-0other-all", "lastEventTimestamp": 9 * 10**12}]}]
        assert self._analyse(monkeypatch, tmp_path, logs)["interfaces_logged"] == ["eni-0other", "eni-busy"]

    def test_streams_that_cannot_be_listed_are_said_and_nothing_is_recorded(self, monkeypatch, tmp_path, caplog):
        logs = FakeLogs(self._records(busy=0.1), RECOMMENDED_FIELDS)
        logs.paginate = lambda **_: (_ for _ in ()).throw(ConnectionError("AccessDenied"))
        out = self._analyse(monkeypatch, tmp_path, logs)
        (warning,) = out["flow_log_check"]["warnings"]
        assert "logs:DescribeLogStreams" in warning and "AccessDenied" in warning and warning in caplog.text
        assert "interfaces_logged" not in out, "an empty list would hold back every group"

    def test_streams_not_named_after_interfaces_record_nothing(self, monkeypatch, tmp_path):
        """A group that central logging copies records into can name its streams after the account."""
        logs = FakeLogs(self._records(busy=0.1), RECOMMENDED_FIELDS)
        logs.paginate = lambda **_: [{"logStreams": [{"logStreamName": "111122223333_flow", "lastEventTimestamp": 9 * 10**12}]}]
        out = self._analyse(monkeypatch, tmp_path, logs)
        assert "interfaces_logged" not in out and "no log stream" in out["flow_log_check"]["warnings"][0]


class TestRecordsThatAwsLost:
    """AWS writes a SKIPDATA line for an interval in which it lost records of an interface. A rule used only then looks
    unused, so analyse records that share of the window, and plan holds a group back from 1% of it."""

    NOW = int(dt.datetime.now(UTC).timestamp())
    HOUR = 3600

    def _analyse(self, monkeypatch, tmp_path, lines, source="log-group", fields=RECOMMENDED_FIELDS, **group):
        """Two days, read from a log group or a bucket. Returns approved.json and the queries that were billed."""
        flow = {"src": "10.1.0.1", "dst": "10.0.0.10", "srcport": 40000, "dstport": 5432, "protocol": "6", "packets": 1,
                "bytes": 60, "start": self.NOW - 100, "end": self.NOW - 40, "action": "ACCEPT", "interface": "eni-0db"}  # fmt: skip
        logs = FakeLogs([flow, *lines], fields, **group)
        text = gzip.compress("\n".join(format_lines([flow, *lines], fields)).encode())
        objects = {"list_objects_v2": [{"Contents": [{"Key": "x.gz", "LastModified": dt.datetime.now(UTC)}]}]}
        bucket = type("S3", (), {"get_paginator": lambda self, op: type("P", (), {"paginate": lambda self, **kw: objects[op]})(),
                                 "get_object": lambda self, **kw: {"Body": io.BytesIO(text)}})()  # fmt: skip
        monkeypatch.setattr(sg_tightener, "_client", lambda service, region=None: bucket if service == "s3" else logs)
        monkeypatch.setattr(sg_tightener, "preflight_flow_logs", lambda cfg: sg_tightener.FlowLogCheck(
            fields=list(fields), warnings=[], errors=[], verified=True, resources=["vpc-1"]))  # fmt: skip
        where = {"log_group": "flow", "s3_bucket": None} if source == "log-group" else {"log_group": None, "s3_bucket": "b"}
        out = sg_tightener.run_analyse(AnalyseConfig(region="eu-west-1", days=2, s3_prefix=None,
                                                     out_path=str(tmp_path / "approved.json"), **where))  # fmt: skip
        return out, logs.queries

    @pytest.mark.parametrize("fields", [DEFAULT_LOG_FORMAT_FIELDS, RECOMMENDED_FIELDS], ids=["default", "custom"])
    @pytest.mark.parametrize("source", ["log-group", "bucket"])
    def test_analyse_records_the_share_of_the_window_lost(self, monkeypatch, tmp_path, caplog, source, fields):
        """Nine lines for twelve hours of the 48: intervals that overlap count once, and so does a repeat."""
        ago = lambda h: self.NOW - int(h * self.HOUR)
        spans = [(40, 34), (39, 35), (38, 33), (33, 32), (32, 31), (32, 31), (30, 28), (29, 28), (20, 19)]
        out, queries = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", ago(a), ago(b)) for a, b in spans]
                                     + [lost("eni-0web", ago(3), ago(2.9))], source, fields)
        assert out["records_lost"] == {"eni-0db": pytest.approx(12 / 48, abs=1e-5), "eni-0web": pytest.approx(0.1 / 48, abs=1e-5)}
        assert [(f["src"], f["dstport"]) for f in out["flows"]] == [("10.1.0.1", 5432)], "a lost interval is no flow"
        (warning,) = out["flow_log_check"]["warnings"]
        assert "2 interface(s)" in warning and "eni-0db: in 25%" in warning and warning in caplog.text
        assert len(queries) == (source == "log-group"), "no second scan of the log is billed"

    @pytest.mark.parametrize("source", ["log-group", "bucket"])
    def test_a_log_without_a_lost_interval_says_nothing(self, monkeypatch, tmp_path, source):
        out, _ = self._analyse(monkeypatch, tmp_path, [], source)
        assert "records_lost" not in out and out["flow_log_check"]["warnings"] == []

    @pytest.mark.parametrize("source", ["log-group", "bucket"])
    def test_a_read_that_takes_an_hour_still_counts_what_was_lost_first(self, monkeypatch, tmp_path, source):
        """The window ends now, whenever that is asked: what the read saw must not have left it by the time it is added up."""
        asked, window = [], AnalyseConfig.window
        monkeypatch.setattr(AnalyseConfig, "window", lambda cfg: window(cfg, dt.datetime.now(UTC) + dt.timedelta(minutes=len(asked))))
        run, unzip = FakeLogs._run, gzip.decompress
        monkeypatch.setattr(FakeLogs, "_run", lambda self, *a: (asked.extend(range(60)), run(self, *a))[1])
        monkeypatch.setattr(gzip, "decompress", lambda body: (asked.extend(range(60)), unzip(body))[1])
        first = int(dt.datetime.now(UTC).timestamp()) - 48 * self.HOUR + 60
        lines = [lost("eni-0db", first + i * 600, first + (i + 1) * 600) for i in range(5)]
        out, _ = self._analyse(monkeypatch, tmp_path, lines, source)
        assert asked and out["records_lost"] == {"eni-0db": pytest.approx(50 / 60 / 48, abs=1e-5)}

    @pytest.mark.parametrize("length", [0, -3600], ids=["none", "ends-before-it-starts"])
    def test_an_interval_of_no_length_is_a_second(self, monkeypatch, tmp_path, length):
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", self.NOW - 60, self.NOW - 60 + length)], "bucket")
        assert out["records_lost"] == {"eni-0db": round(1 / 172800, 6)}

    def test_the_share_is_of_the_days_the_log_group_holds(self, monkeypatch, tmp_path):
        """A group that keeps one day holds nothing of the first of two: six hours lost are a quarter of its log."""
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", self.NOW - 8 * self.HOUR, self.NOW - 2 * self.HOUR)], retention_days=1)
        assert out["records_lost"] == {"eni-0db": pytest.approx(0.25, abs=1e-5)}

    def test_a_log_group_younger_than_a_day_counts_the_hours_it_holds(self, monkeypatch, tmp_path):
        """It holds 0 whole days, which approved.json says; the share is of the ten hours it does hold."""
        now = dt.datetime.now(UTC).timestamp()
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", int(now) - 2 * self.HOUR, int(now) - self.HOUR)], created=now - 10 * self.HOUR)
        assert out["records_lost"] == {"eni-0db": pytest.approx(0.1, abs=1e-4)} and out["days"] == 0

    @pytest.mark.parametrize("held", [dt.timedelta(minutes=30), dt.timedelta(0)], ids=str)
    def test_a_share_is_never_more_than_all(self, monkeypatch, tmp_path, held):
        monkeypatch.setattr(sg_tightener, "_time_held", lambda cfg: (held, "it was created then"))
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", self.NOW - 2 * self.HOUR, self.NOW - self.HOUR)])
        assert out["records_lost"] == {"eni-0db": 1.0}

    def test_an_answer_at_the_row_limit_is_split_and_loses_no_interval(self, monkeypatch, tmp_path):
        monkeypatch.setattr(sg_tightener, "INSIGHTS_ROW_LIMIT", 5)
        lines = [lost("eni-0db", self.NOW - h * self.HOUR, self.NOW - h * self.HOUR + 1800) for h in range(1, 25)]
        out, queries = self._analyse(monkeypatch, tmp_path, lines)
        assert out["records_lost"] == {"eni-0db": pytest.approx(12 / 48, abs=1e-5)} and len(queries) > 1

    @pytest.mark.parametrize("missing", ["interface-id", "log-status", "start", "end"])
    @pytest.mark.parametrize("source", ["log-group", "bucket"])
    def test_a_format_that_cannot_tell_says_so(self, monkeypatch, tmp_path, caplog, source, missing):
        fields = [f for f in RECOMMENDED_FIELDS if f != missing]
        monkeypatch.setattr(sg_tightener, "_interfaces_with_records", lambda cfg: (None, None))
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", self.NOW - 9999, self.NOW - 60)], source, fields)
        (warning,) = out["flow_log_check"]["warnings"]
        assert "SKIPDATA" in warning and "cannot be told" in warning and warning in caplog.text and "records_lost" not in out

    def test_a_log_group_read_for_sources_only_says_that_it_cannot_tell(self, monkeypatch, tmp_path):
        """Its format has no destination, so another query reads it, which does not ask for lost intervals."""
        fields = [f for f in RECOMMENDED_FIELDS if f not in ("dstaddr", "pkt-dstaddr")]
        line = lost("eni-0db", self.NOW - 9999, self.NOW - 60)
        for source, told in (("log-group", False), ("bucket", True)):
            out, _ = self._analyse(monkeypatch, tmp_path, [line], source, fields)
            assert ("records_lost" in out) is told and "flows" not in out
            assert ("cannot be told" in out["flow_log_check"]["warnings"][0]) is not told

    @pytest.mark.parametrize("field", ["lost_from", "lost_to"])
    @pytest.mark.parametrize("cell", [None, {}, {"value": ""}, {"value": "NaN"}, {"value": "Infinity"}, {"value": "-"}],
                             ids=["no-cell", "no-value", "empty", "nan", "infinity", "dash"])  # fmt: skip
    def test_an_answer_that_cannot_be_read_is_not_read_as_nothing_lost(self, monkeypatch, tmp_path, field, cell):
        """Insights can leave out a value it could not work out. That must not look like a log that lost nothing, or stop
        an analysis that worked before."""
        run = FakeLogs._run
        monkeypatch.setattr(FakeLogs, "_run", lambda self, *a: [
            [c if c["field"] != field else {"field": field, **cell} for c in row if c["field"] != field or cell is not None]
            for row in run(self, *a)])  # fmt: skip
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", self.NOW - 9999, self.NOW - 60)])
        (warning,) = out["flow_log_check"]["warnings"]
        assert f"{2 if field == 'lost_from' else 1} line(s)" in warning and "could not be read" in warning
        assert "records_lost" not in out and [f["src"] for f in out["flows"]] == ["10.1.0.1"]

    @pytest.mark.parametrize("source", ["log-group", "bucket"])
    def test_what_can_be_read_counts_beside_what_cannot(self, monkeypatch, tmp_path, caplog, source):
        run = FakeLogs._run
        monkeypatch.setattr(FakeLogs, "_run", lambda self, *a: [
            [c for c in row if c["field"] != "lost_to" or {"field": "f2", "value": "eni-0web"} not in row] for row in run(self, *a)])  # fmt: skip
        out, _ = self._analyse(monkeypatch, tmp_path, [
            lost("eni-0db", self.NOW - 8 * self.HOUR, self.NOW - 2 * self.HOUR),
            lost("eni-0web", self.NOW - 700, self.NOW - 100 if source == "log-group" else "-")], source)  # fmt: skip
        told, untold = out["flow_log_check"]["warnings"]
        assert out["records_lost"] == {"eni-0db": pytest.approx(6 / 48, abs=1e-5)} and "12.5%" in told
        assert "1 line(s)" in untold and "could not be read" in untold and untold in caplog.text

    @pytest.mark.parametrize("source", ["log-group", "bucket"])
    def test_a_flow_in_a_line_that_says_skipdata_is_kept(self, monkeypatch, tmp_path, source):
        """AWS shows dashes there. If it ever names a client, that client is one."""
        line = format_line({**generate_records(sample_topology(), T0, T0 + dt.timedelta(hours=1))[0], "src": "10.1.0.9", "start": self.NOW - 700,
                            "end": self.NOW - 100, "interface": "eni-0db", "action": "ACCEPT"}, RECOMMENDED_FIELDS)  # fmt: skip
        monkeypatch.setattr(flowgen, "format_line", lambda rec, fields, real=format_line: (
            line.replace(" OK ", " SKIPDATA ") if rec.get("log-status") else real(rec, fields)))  # fmt: skip
        out, _ = self._analyse(monkeypatch, tmp_path, [lost("eni-0db", self.NOW - 700, self.NOW - 100)], source)
        assert "10.1.0.9" in [f["src"] for f in out["flows"]] and out["records_lost"] == {"eni-0db": pytest.approx(600 / 172800, abs=1e-5)}

    def test_sg_diagnose_does_not_ask_for_it(self, monkeypatch):
        """It reads refused flows through the same reader, and has no use for what was lost."""
        logs = FakeLogs([], DEFAULT_LOG_FORMAT_FIELDS)
        monkeypatch.setattr(sg_tightener, "_client", lambda service, region=None: logs)
        cfg = AnalyseConfig(region="x", days=1, log_group="flow", s3_bucket=None, s3_prefix=None, out_path="", accepted_only=False)
        assert sg_tightener._analyse_flows_from_cloudwatch(cfg, DEFAULT_LOG_FORMAT_FIELDS) == []
        assert "SKIPDATA" not in logs.queries[0][0] and "REJECT" in logs.queries[0][0]

    def test_a_damaged_line_does_not_stop_the_analysis_and_every_file_counts(self):
        cfg = AnalyseConfig(region="eu-west-1", days=2, log_group=None, s3_bucket="b", s3_prefix=None, out_path="")
        line = "2 123456789012 eni-0db - - - - - - - {} - SKIPDATA".format
        bad = [line("- -"), line("x y"), line("- 1790000060"), line("1790000000 -"), "eni-0db SKIPDATA",
               "2 123456789012 eni-0db - - - - - - - 1790000000 1790000060 SKIPDATA -"]  # the last in another format
        sg_tightener._note_interfaces(cfg, bad, DEFAULT_LOG_FORMAT_FIELDS)
        assert cfg.records_lost == {} and cfg.lost_unread == 4, "told, and what it lost cannot be read; the others say nothing"
        for times in ("1790000000 1790000060", "1790000600 1790000660"):
            sg_tightener._note_interfaces(cfg, [line(times)], DEFAULT_LOG_FORMAT_FIELDS)
        assert cfg.records_lost == {"eni-0db": [(1790000000, 1790000060), (1790000600, 1790000660)]}

    def test_the_query_names_the_fields_as_aws_does(self):
        """Written out, as the stand-in for Logs Insights would take any name both sides agree on."""
        q, _ = build_flow_stats_query(DEFAULT_LOG_FORMAT_FIELDS, by=("src", "interface"), action="ACCEPT", lost=True)
        assert q == ('fields @timestamp | filter action = "ACCEPT" or logStatus = "SKIPDATA"'
                     ' | fields (strlen(logStatus) - 2) / 6 * startTime as lost_from'
                     " | stats count(*) as records, sum(packets) as packets_sum, sum(bytes) as bytes_sum, max(endTime) as lost_to"
                     " by srcAddr, interfaceId, lost_from | limit 10000")  # fmt: skip

    SGS = [_group("sg-db", _rule(5432, "10.0.0.0/8"), _rule(9999, "10.0.0.0/8")), _group("sg-web", _rule(443, "10.0.0.0/8"))]
    ENIS = [{**_eni(ip, gid), "NetworkInterfaceId": eni, "Status": "in-use"} for ip, gid, eni in (
        ("10.0.0.10", "sg-db", "eni-0db"), ("10.0.0.11", "sg-db", "eni-0db2"), ("10.0.0.12", "sg-web", "eni-0web"))]  # fmt: skip
    FLOWS = [_flow("10.1.2.3", "10.0.0.10", 5432), _flow("10.1.2.3", "10.0.0.12", 443)]

    def _plan(self, lost, enis=None):
        plan = build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=enis or self.ENIS, lost=lost)
        return {g["group_id"]: g.get("records_lost") for g in plan["groups"]}, {g["group_id"]: g["reason"] for g in plan["skipped_groups"]}

    @pytest.mark.parametrize("lost", [{"eni-0db": 0.01}, {"eni-0db2": 0.5}, {"eni-0db": 0.2, "eni-0db2": 0.001},
                                      {"eni-0db": 0.001, "eni-0db2": 0.2}])  # fmt: skip
    def test_one_interface_that_lost_one_percent_holds_its_group_back(self, lost):
        assert self._plan(lost) == ({"sg-web": None}, {"sg-db": sg_tightener.LOST_REASON})
        assert "SKIPDATA" in sg_tightener.LOST_REASON and "1%" in sg_tightener.LOST_REASON

    def test_a_group_that_lost_less_is_planned_and_shows_it(self, caplog):
        assert self._plan({"eni-0db": 0.0099, "eni-0db2": 0.002}) == ({"sg-db": 0.0099, "sg-web": None}, {})
        assert "sg-db" in caplog.text and "0.99%" in caplog.text

    @pytest.mark.parametrize("lost", [None, {}, {"eni-0gone": 0.9}], ids=["not-said", "none", "another-interface"])
    def test_nothing_lost_plans_as_before(self, lost, caplog):
        assert self._plan(lost) == ({"sg-db": None, "sg-web": None}, {}) and "SKIPDATA" not in caplog.text

    def test_a_group_held_back_for_another_reason_keeps_that_reason(self):
        plan = build_plan(self.SGS, ["10.1.2.3"], flows=self.FLOWS, interfaces=self.ENIS, lost={"eni-0db": 0.5}, logged=["eni-0web"])
        assert {g["group_id"]: g["reason"] for g in plan["skipped_groups"]} == {"sg-db": sg_tightener.SILENT_REASON}

    def test_an_interface_detached_since_counts_too(self):
        """Its group is planned on the traffic it logged before, so what was lost before matters as well."""
        off = [{**self.ENIS[0], "Status": "available"}, *self.ENIS[1:]]
        assert self._plan({"eni-0db": 0.3}, off)[1] == {"sg-db": sg_tightener.LOST_REASON}

    @pytest.mark.parametrize("flows", [None, FLOWS], ids=["approved-v1", "approved-v2"])
    @pytest.mark.parametrize("said, skipped", [({"records_lost": {"eni-0db": 0.3}}, ["sg-db"]), ({}, [])], ids=["said", "not-said"])
    def test_plan_reads_it_from_either_approved_format(self, monkeypatch, flows, said, skipped):
        monkeypatch.setattr(sg_tightener, "_list_security_groups", lambda region: self.SGS)
        monkeypatch.setattr(sg_tightener, "_list_network_interfaces", lambda region: self.ENIS)
        monkeypatch.setattr(sg_tightener, "_list_privatelink_services", lambda region: ([], []))
        monkeypatch.setattr(sg_tightener, "_list_vpc_ipv6", lambda region: [])
        approved = {"ips": ["10.1.2.3"], "flow_log_check": {"resources": ["vpc-1"]}, **said,
                    **({} if flows is None else {"flows": flows})}  # fmt: skip
        plan = sg_tightener.plan_from_approved(approved, "eu-west-1")
        assert [g["group_id"] for g in plan["skipped_groups"]] == skipped


class TestMinPrefix:
    """An optional floor on how narrow an IPv4 replacement may be: never past the rule it replaces."""

    @staticmethod
    def _plan(rule_cidr, ips, **kw):
        return build_plan([_group("sg-1", _rule(443, rule_cidr))], ips, tolerance=0.0, **kw)

    def test_three_sources_in_one_24_give_that_24(self):
        ips = ["10.1.2.3", "10.1.2.77", "10.1.2.200"]
        assert _granted(self._plan("10.0.0.0/8", ips, min_prefix=24), "sg-1") == {(443, "10.1.2.0/24")}
        assert _granted(self._plan("10.0.0.0/8", ips), "sg-1") == {(443, f"{ip}/32") for ip in ips}

    def test_sources_in_two_24s_give_two_24s_and_nothing_wider(self):
        plan = self._plan("10.0.0.0/8", ["10.1.2.3", "10.1.9.4"], min_prefix=24)
        assert _granted(plan, "sg-1") == {(443, "10.1.2.0/24"), (443, "10.1.9.0/24")}

    def test_a_floor_wider_than_the_rule_gives_the_rule_which_is_left_as_it_is(self):
        """The /24 is clipped to the /26 rule, and a rule replaced by itself is no change: it is in neither list."""
        cover = sg_tightener._rule_cover(ipaddress.ip_network("10.1.2.64/26"), ["10.1.2.70"], 5, 0.0, 24)
        assert [str(n) for n in cover.blocks(5)] == ["10.1.2.64/26"]
        assert self._plan("10.1.2.64/26", ["10.1.2.70"], min_prefix=24, prefix_threshold=28)["groups"] == []
        both = build_plan([_group("sg-1", _rule(443, "10.1.2.64/26"), _rule(22, "10.0.0.0/8"))], ["10.1.2.70"],
                          tolerance=0.0, min_prefix=24, prefix_threshold=28)
        (g,) = both["groups"]
        assert [(p["FromPort"], [r["CidrIp"] for r in p["IpRanges"]]) for p in g["revoke"]] == [(22, ["10.0.0.0/8"])]
        assert g["revoke"] == g["restore"] and _granted(both, "sg-1") == {(22, "10.1.2.0/24")}
        assert [p["FromPort"] for p in g["authorise"]] == [22], "no empty entry for the port whose rule stays"

    def test_the_floor_without_a_rule_to_stay_inside_widens_nothing(self):
        xs = [int(ipaddress.ip_address("192.168.1.1"))]
        assert sg_tightener._tolerance_blocks(xs, 0.0, min_prefix=12) == [(xs[0], 32, 1)]

    @pytest.mark.parametrize("seed", range(40))
    def test_any_floor_keeps_every_source_inside_the_rule_and_the_budget(self, seed):
        rng = random.Random(seed)
        rule = ipaddress.ip_network(rng.choice(["10.0.0.0/8", "10.1.0.0/16", "172.16.0.0/12", "192.168.0.0/20"]))
        rules = [rule, *map(ipaddress.ip_network, ("10.1.2.0/23", "10.1.0.0/23"))]  # two neighbours, in or out of it
        floor, budget = rng.randint(1, 31), rng.choice([3, 5, 60])
        ips = [str(rule[rng.randrange(rule.num_addresses)]) for _ in range(rng.randint(1, 40))]
        ips += rng.sample(["10.1.0.9", "10.1.1.9", "10.1.2.9", "10.1.3.9"], rng.randint(0, 4))
        sg = _group("sg-1", *(_rule(443, str(r)) for r in rules))
        plan = build_plan([sg], ips, tolerance=rng.choice([0.0, 0.3]), min_prefix=floor, max_rules=budget)
        revoked = [ipaddress.ip_network(r["CidrIp"]) for g in plan["groups"] for p in g["revoke"] for r in p["IpRanges"]]
        got = [ipaddress.ip_network(c) for _p, c in _granted(plan, "sg-1")] if plan["groups"] else []
        stays = [n for n in rules if n not in revoked]
        assert not set(got) & set(rules), "a rule is never written again, revoked or not"
        assert all(any(n.subnet_of(r) for r in revoked) or
                   list(ipaddress.collapse_addresses(r for r in revoked if r.subnet_of(n))) == [n] for n in got),             "nothing outside the rules it replaces"
        assert all(n.prefixlen <= floor for n in got), "nothing narrower than the floor"
        assert len(got) + len(stays) <= budget
        for ip in ips:
            a = ipaddress.ip_address(ip)
            assert not any(a in r for r in rules) or any(a in n for n in got + stays), f"{ip} lost"

    def test_the_floor_still_counts_against_the_rule_budget(self):
        ips = [f"10.1.{i}.5" for i in (2, 9, 40, 200)]
        plan = self._plan("10.0.0.0/8", ips, min_prefix=24, max_rules=2)
        got = [ipaddress.ip_network(c) for _p, c in _granted(plan, "sg-1")]
        assert len(got) <= 2 and all(n.prefixlen <= 24 and n.subnet_of(ipaddress.ip_network("10.0.0.0/8")) for n in got)
        assert all(any(ipaddress.ip_address(ip) in n for n in got) for ip in ips)

    def test_tolerance_may_still_widen_past_the_floor(self):
        ips = [f"10.1.2.{i}" for i in range(256)] + [f"10.1.3.{i}" for i in range(200)] + ["10.5.5.5"]
        plan = build_plan([_group("sg-1", _rule(443, "10.0.0.0/8"))], ips, tolerance=0.3, min_prefix=24)
        assert _granted(plan, "sg-1") == {(443, "10.1.2.0/23"), (443, "10.5.5.0/24")}  # the /23 kept, the /32 floored

    def test_ipv6_replacements_are_not_floored(self):
        sg = _group("sg-1", {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "Ipv6Ranges": [{"CidrIpv6": "fd00::/8"}]})
        one = build_plan([sg], ["fd00:1:2:3::9"], tolerance=0.0)["groups"][0]["authorise"]
        assert build_plan([sg], ["fd00:1:2:3::9"], tolerance=0.0, min_prefix=8)["groups"][0]["authorise"] == one

    def test_the_plan_records_a_floor_only_when_one_is_set(self):
        assert "min_prefix" not in self._plan("10.0.0.0/8", ["10.1.2.3"])
        assert "min_prefix" not in self._plan("10.0.0.0/8", ["10.1.2.3"], min_prefix=32)
        assert self._plan("10.0.0.0/8", ["10.1.2.3"], min_prefix=24)["min_prefix"] == 24

    @pytest.mark.parametrize("bad", [0, 33, -1, 24.5, "24", True])
    def test_a_floor_that_is_not_a_prefix_length_is_refused(self, bad):
        with pytest.raises(ValueError, match="min_prefix"):
            self._plan("10.0.0.0/8", ["10.1.2.3"], min_prefix=bad)

    def test_cli_passes_the_floor_and_refuses_one_out_of_range(self, monkeypatch, tmp_path, capsys):
        seen = {}

        def fake(approved, region, **kw):
            seen.update(kw)
            return {"groups": []}

        monkeypatch.setattr(sg_tightener, "plan_from_approved", fake)
        monkeypatch.setattr(sg_tightener, "caller_arn", lambda: None)
        monkeypatch.setattr(sg_tightener, "use_profile", lambda profile: None)
        approved = tmp_path / "a.json"
        approved.write_text("{}", encoding="utf-8")
        base = ["plan", "--region", "eu-west-1", "--approved", str(approved), "--out", str(tmp_path / "p.json")]
        assert sg_tightener.main(base) == 0 and seen["min_prefix"] == 32 and seen["narrow_ports"] is True
        assert sg_tightener.main([*base, "--min-prefix", "24"]) == 0 and seen["min_prefix"] == 24
        assert sg_tightener.main([*base, "--no-narrow-ports"]) == 0 and seen["narrow_ports"] is False
        for bad in ("0", "33", "x"):
            with pytest.raises(SystemExit):
                sg_tightener.main([*base, "--min-prefix", bad])
            assert "1 to 32" in capsys.readouterr().err


class TestRuleReplacedByItself:
    """With a floor, a replacement that is the rule it replaces is no change. Revoking it and writing it again
    would drop its description, and a change request made from the plan would keep the removal alone (the add is
    already wanted)."""

    DENSE = [f"10.1.2.{i}" for i in range(256)] + [f"10.1.3.{i}" for i in range(200)]  # 456 of a /23: within 30%
    SG = _group("sg-1", _rule(443, "10.1.2.0/23"))

    def test_a_rule_the_floor_gives_back_whole_is_not_in_the_plan(self):
        plan = build_plan([self.SG], self.DENSE, min_prefix=24)
        assert plan["groups"] == [] and plan["skipped_groups"] == []

    def test_without_a_floor_the_plan_is_what_it_always_was(self):
        (g,) = build_plan([self.SG], self.DENSE)["groups"]
        assert [r["CidrIp"] for p in g["revoke"] for r in p["IpRanges"]] == ["10.1.2.0/23"]
        assert _granted({"groups": [g]}, "sg-1") == {(443, "10.1.2.0/23")}

    def test_two_halves_that_merge_back_into_the_rule_leave_it_alone(self):
        assert build_plan([self.SG], ["10.1.2.3", "10.1.3.9"], tolerance=0.0, min_prefix=24)["groups"] == []
        assert _granted(build_plan([self.SG], ["10.1.2.3", "10.1.3.9"], tolerance=0.0), "sg-1") == {
            (443, "10.1.2.3/32"), (443, "10.1.3.9/32")}

    def test_neighbouring_rules_that_are_each_their_own_replacement_both_stay(self, caplog):
        """Decided per rule: merged first, the two would come to a /22 that is neither, and both be rewritten."""
        sg = _group("sg-1", _rule(443, "10.1.0.0/23"), _rule(443, "10.1.2.0/23"))
        ips = ["10.1.0.5", "10.1.1.5", "10.1.2.5", "10.1.3.5"]
        with caplog.at_level("INFO", logger="sg_tightener"):
            assert build_plan([sg], ips, tolerance=0.0, min_prefix=24)["groups"] == []
        assert "sg-1: 2 rule(s) left as they are" in caplog.text
        one = build_plan([sg], ips[:3], tolerance=0.0, min_prefix=24)  # the second rule is half used: narrowed
        (g,) = one["groups"]
        assert [r["CidrIp"] for p in g["revoke"] for r in p["IpRanges"]] == ["10.1.2.0/23"]
        assert _granted(one, "sg-1") == {(443, "10.1.2.0/24")}

    def test_a_wider_rules_blocks_do_not_swallow_a_rule_that_stays(self):
        sg = _group("sg-1", _rule(443, "10.1.2.0/23"), _rule(443, "10.0.0.0/8"))
        plan = build_plan([sg], ["10.1.0.5", "10.1.1.5", "10.1.2.5", "10.1.3.5"], tolerance=0.0, min_prefix=24)
        (g,) = plan["groups"]
        assert [r["CidrIp"] for p in g["revoke"] for r in p["IpRanges"]] == ["10.0.0.0/8"]
        assert _granted(plan, "sg-1") == {(443, "10.1.0.0/22")}, "what the /8 is cut to; the /23 inside it is not touched"
        apart = build_plan([sg], ["10.1.2.5", "10.1.3.5", "10.9.9.9"], tolerance=0.0, min_prefix=24)
        assert _granted(apart, "sg-1") == {(443, "10.9.9.0/24")}, "the /8's copy of the /23 that stays is not written"

    def test_a_rule_given_back_whole_by_another_rules_blocks_stays(self):
        """The /16 is cut to exactly the /23, which is there already: the /16 goes and nothing is written."""
        sg = _group("sg-1", _rule(443, "10.1.2.0/23"), _rule(443, "10.1.0.0/16"))
        (g,) = build_plan([sg], ["10.1.2.5", "10.1.3.5"], tolerance=0.0, min_prefix=24)["groups"]
        assert [r["CidrIp"] for p in g["revoke"] for r in p["IpRanges"]] == ["10.1.0.0/16"]
        assert g["authorise"] == [] and g["removed_without_evidence"] == []

    def test_on_a_tight_budget_a_rule_the_merged_blocks_come_to_stays(self):
        """Five rules for both: the /22's own blocks are not the /22, but merged with the /8's they are exactly
        it. It is not revoked and written again; the /8 goes, and nothing is written inside the /22 that stays."""
        sg = _group("sg-1", _rule(443, "10.0.0.0/8"), _rule(443, "10.1.0.0/22"))
        ips = ["10.1.0.2", "10.1.1.100", "10.1.1.104", "10.1.1.110", "10.1.1.67", "10.1.1.85", "10.1.2.160", "10.1.3.152"]
        own = sg_tightener._rule_cover(ipaddress.ip_network("10.1.0.0/22"), ips, 5, 0.0, 25)
        assert len(own.blocks(5)) > 1, "with rules to spare the /22 alone is narrowed, not kept whole"
        (g,) = build_plan([sg], ips, tolerance=0.0, min_prefix=25, max_rules=5)["groups"]
        assert [r["CidrIp"] for p in g["revoke"] for r in p["IpRanges"]] == ["10.0.0.0/8"] and g["authorise"] == []

    def test_a_rule_that_stays_on_one_port_does_not_hide_the_same_block_on_another(self):
        sg = _group("sg-1", _rule(443, "10.1.2.0/23"), _rule(22, "10.0.0.0/8"))
        plan = build_plan([sg], ["10.1.2.5", "10.1.3.5"], tolerance=0.0, min_prefix=24)
        assert _granted(plan, "sg-1") == {(22, "10.1.2.0/23")}

    def test_nothing_is_written_inside_a_rule_that_stays(self):
        """Three rules for both: the /23 gets one and is its own replacement; the /16's two /28s are inside it."""
        sg = _group("sg-1", _rule(443, "10.1.2.0/23"), _rule(443, "10.1.0.0/16"))
        (g,) = build_plan([sg], ["10.1.2.5", "10.1.3.5"], tolerance=0.0, min_prefix=28, max_rules=3)["groups"]
        assert [r["CidrIp"] for p in g["revoke"] for r in p["IpRanges"]] == ["10.1.0.0/16"] and g["authorise"] == []

    def test_only_that_rule_stays_and_the_others_are_still_narrowed(self):
        sg = _group("sg-1", _rule(443, "10.1.2.0/23"), _rule(443, "10.0.0.0/8"), _rule(22, "10.1.2.0/23"))
        flows = [_flow(ip, "10.9.9.9", 443) for ip in [*self.DENSE, "10.200.0.1"]]
        plan = build_plan([sg], [*self.DENSE, "10.200.0.1"], flows=flows, interfaces=[_eni("10.9.9.9", "sg-1")],
                          min_prefix=24)
        (g,) = plan["groups"]
        assert sorted((p["FromPort"], r["CidrIp"]) for p in g["revoke"] for r in p["IpRanges"]) == [
            (22, "10.1.2.0/23"), (443, "10.0.0.0/8")]
        assert g["revoke"] == g["restore"]
        assert _granted(plan, "sg-1") == {(443, "10.200.0.0/24")}, "the /23 the /8 would be cut to is already there"
        assert g["removed_without_evidence"] == [{"cidr": "10.1.2.0/23", "protocol": "tcp", "from_port": 22, "to_port": 22}]

    def test_an_ipv6_rule_replaced_by_itself_stays_too(self):
        sg = _group("sg-1", {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "Ipv6Ranges": [{"CidrIpv6": "fd00:1:2::/63"}]})
        assert build_plan([sg], ["fd00:1:2::9", "fd00:1:2:1::9"], min_prefix=24)["groups"] == []
        assert len(build_plan([sg], ["fd00:1:2::9"], min_prefix=24)["groups"]) == 1
        mixed = {**sg, "IpPermissions": [{**sg["IpPermissions"][0], "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}
        (g,) = build_plan([mixed], ["fd00:1:2::9", "fd00:1:2:1::9", "10.1.2.3"], min_prefix=24)["groups"]
        assert g["revoke"] == [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]
        assert [list(p) for p in g["authorise"]] == [["IpProtocol", "FromPort", "ToPort", "IpRanges"]], "no IPv6 written again"
        wide = {**sg, "IpPermissions": [{**sg["IpPermissions"][0], "Ipv6Ranges": [{"CidrIpv6": "fd00:1:2::/63"}, {"CidrIpv6": "fd00::/8"}]}]}
        (g,) = build_plan([wide], ["fd00:1:2::9", "fd00:1:2:1::9", "fd00:9::1"], tolerance=0.0, min_prefix=24)["groups"]
        assert g["revoke"][0]["Ipv6Ranges"] == [{"CidrIpv6": "fd00::/8"}]
        assert [r["CidrIpv6"] for r in g["authorise"][0]["Ipv6Ranges"]] == ["fd00:9::/64"], "the /8's copy of the /63 is not written"

    def test_a_change_request_from_such_a_plan_does_not_remove_the_rule(self):
        import sg_db
        sg = _group("sg-1", _rule(443, "10.1.2.0/23"), _rule(22, "10.0.0.0/8"))
        changes = sg_db.plan_changes(build_plan([sg], [*self.DENSE, "10.7.7.7"], min_prefix=24), "111122223333")
        assert [(op, r[2], r[4]) for _g, op, r, _d in changes] == [("remove", 22, "10.0.0.0/8"), ("add", 22, "10.1.2.0/23"),
                                                                   ("add", 22, "10.7.7.0/24")]


class TestRepliesAndScanners:
    """A group whose only evidence is replies to its own connections (ports from EPHEMERAL up) or approved
    scanners is held back: narrowing it to those sources would cut every real client."""
    ENIS = [_eni("10.2.0.10", "sg-db")]
    REPLIES = [_flow("10.3.0.9", "10.2.0.10", 49152), _flow("10.4.0.9", "10.2.0.10", 51000)]
    SCAN = [_flow("10.9.9.9", "10.2.0.10", 5432), _flow("10.9.9.9", "10.2.0.10", 22)]

    @staticmethod
    def _plan(perm, flows, **kw):
        return build_plan([_group("sg-db", perm)], sorted({f["src"] for f in flows}), flows=flows,
                          interfaces=TestRepliesAndScanners.ENIS, **kw)

    def test_a_group_reached_only_by_replies_is_held_back(self):
        plan = self._plan(_rule(0, "10.0.0.0/8", to_port=65535), self.REPLIES)
        assert plan["groups"] == []
        assert plan["skipped_groups"] == [{"group_id": "sg-db", "group_name": "sg-db",
                                           "reason": sg_tightener.REPLIES_ONLY_REASON}]

    def test_a_group_reached_only_by_a_scanner_is_held_back_only_when_the_scanner_is_named(self):
        held = self._plan(_rule(0, "10.0.0.0/8", to_port=65535), self.SCAN, scanners=["10.9.9.0/24"])
        assert held["groups"] == [] and [s["group_id"] for s in held["skipped_groups"]] == ["sg-db"]
        assert _granted(self._plan(_rule(0, "10.0.0.0/8", to_port=65535), self.SCAN), "sg-db") == {(22, "10.9.9.9/32"), (5432, "10.9.9.9/32")}

    def test_one_real_client_means_the_group_is_planned_and_keeps_it(self):
        flows = [*self.REPLIES, *self.SCAN, _flow("10.5.0.7", "10.2.0.10", 5432)]
        plan = self._plan(_rule(0, "10.0.0.0/8", to_port=65535), flows, scanners=["10.9.9.0/24"])
        assert plan["skipped_groups"] == []
        assert (5432, "10.5.0.7/32") in _granted(plan, "sg-db")

    def test_a_client_of_an_interface_that_is_gone_does_not_stop_the_group_being_held_back(self):
        """It may have been any group's client, so it says nothing about who reaches this one."""
        plan = self._plan(_rule(0, "10.0.0.0/8", to_port=65535), [*self.REPLIES, _flow("10.5.0.7", "10.2.0.99", 5432)])
        assert plan["groups"] == [] and [s["group_id"] for s in plan["skipped_groups"]] == ["sg-db"]

    @pytest.mark.parametrize("port", [5432, 50000])
    def test_looking_for_a_client_keeps_no_row_for_each_flow(self, port):
        """A row for each source, port and rule took more memory than all the rest of the plan. Three rules
        admit these 20,000 flows: 13 MB with those rows, about 1 MB without, whether the first is a client's or none is."""
        flows = [_flow(f"10.1.{i // 250}.{i % 250}", "10.2.0.10", port + p) for i in range(1000) for p in range(20)]
        ips = sorted({f["src"] for f in flows})
        sg = _group("sg-db", *(_rule(0, "10.0.0.0/8", to_port=to) for to in (65533, 65534, 65535)))
        tracemalloc.start()
        try:
            plan = build_plan([sg], ips, flows=flows, interfaces=[_eni("10.2.0.10", "sg-db")])
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert len(plan["groups"]) == (port == 5432)
        assert peak < 6e6, f"{peak / 1e6:.0f} MB for 20,000 flows: a row is kept for each"

    def test_an_ipv6_client_is_a_client(self):
        perm = {**_rule(0, "10.0.0.0/8", to_port=65535), "Ipv6Ranges": [{"CidrIpv6": "fd00::/8"}]}
        plan = self._plan(perm, [*self.REPLIES, _flow("fd00::7", "10.2.0.10", 5432)])
        assert plan["skipped_groups"] == [] and [g["group_id"] for g in plan["groups"]] == ["sg-db"]

    def test_a_client_of_one_rule_is_enough_when_the_next_rule_saw_only_replies(self):
        """Which rule comes first must not matter: the group has a client, so it is planned."""
        rules = [_rule(5432, "10.0.0.0/8"), _rule(32768, "10.0.0.0/8", to_port=65535)]
        flows = [*self.REPLIES, _flow("10.5.0.7", "10.2.0.10", 5432)]
        for perms in (rules, rules[::-1]):
            plan = build_plan([_group("sg-db", *perms)], sorted({f["src"] for f in flows}), flows=flows, interfaces=self.ENIS)
            assert plan["skipped_groups"] == [] and [g["group_id"] for g in plan["groups"]] == ["sg-db"]

    def test_replies_no_rule_admits_leave_a_group_without_evidence_as_before(self):
        """Replies reach every host that opens connections. Only flows that count for an eligible rule decide:
        a database rule no client used is still removed without evidence, not held back."""
        plan = self._plan(_rule(5432, "10.0.0.0/8"), self.REPLIES)
        assert plan["skipped_groups"] == []
        assert [r["cidr"] for r in plan["groups"][0]["removed_without_evidence"]] == ["10.0.0.0/8"]

    def test_a_client_outside_every_rule_does_not_count_as_one(self):
        """Only flows a rule admits, from a source inside it, are evidence: a flow from outside the rule is not a
        client of it, so it does not stop the group being held back."""
        plan = self._plan(_rule(0, "10.0.0.0/8", to_port=65535), [*self.REPLIES, _flow("172.16.4.4", "10.2.0.10", 22)])
        assert plan["groups"] == [] and [s["group_id"] for s in plan["skipped_groups"]] == ["sg-db"]

    @pytest.mark.parametrize("bad, why", [("0.0.0.0/0", "private range"), ("198.51.100.0/24", "private range"),
                                          ("10.0.0.0/7", "private range"), ("2001:db8::/32", "IPv4 address or CIDR"),
                                          ("nope", "IPv4 address or CIDR")])
    def test_build_plan_refuses_a_scanner_range_the_cli_would_refuse(self, bad, why):
        """Called as an API, build_plan took any IPv4 range: a public one held back nothing, as no public source is
        evidence, and 0.0.0.0/0 held back every group with a client. It checks them as plan --scanner does."""
        with pytest.raises(ValueError, match=re.escape(f"scanners: {bad!r} must be ") + ".*" + why):
            self._plan(_rule(0, "10.0.0.0/8", to_port=65535), self.SCAN, scanners=["10.9.9.0/24", bad])
        assert self._plan(_rule(0, "10.0.0.0/8", to_port=65535), self.SCAN, scanners=["10.9.9.7/24"])["groups"] == []

    def test_a_scanner_in_shared_address_space_is_a_scanner_through_the_api_as_through_the_cli(self):
        """100.64.0.0/10 (RFC 6598) counts as private here, as EKS pods use it, so --scanner accepts it too."""
        scan = [_flow("100.64.9.9", "10.2.0.10", 5432)]
        perm = {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "100.64.0.0/10"}]}
        assert self._plan(perm, scan, scanners=["100.64.9.0/24"])["groups"] == []
        assert sg_tightener._scanner_cidr("100.64.9.0/24") == "100.64.9.0/24"

    def test_cli_passes_scanners_and_refuses_one_that_is_not_a_private_ipv4_range(self, monkeypatch, tmp_path, capsys):
        seen = {}

        def fake(approved, region, **kw):
            seen.update(kw)
            return {"groups": []}

        monkeypatch.setattr(sg_tightener, "plan_from_approved", fake)
        monkeypatch.setattr(sg_tightener, "caller_arn", lambda: None)
        monkeypatch.setattr(sg_tightener, "use_profile", lambda profile: None)
        approved = tmp_path / "a.json"
        approved.write_text("{}", encoding="utf-8")
        base = ["plan", "--region", "eu-west-1", "--approved", str(approved), "--out", str(tmp_path / "p.json")]
        assert sg_tightener.main(base) == 0 and seen["scanners"] == []
        assert sg_tightener.main([*base, "--scanner", "10.20.30.7/24", "--scanner", "172.16.0.9"]) == 0
        assert seen["scanners"] == ["10.20.30.0/24", "172.16.0.9/32"]
        for bad, why in (("2001:db8::/32", "IPv4 address or CIDR"), ("nope", "IPv4 address or CIDR"),
                         ("0.0.0.0/0", "private range"), ("192.0.2.0/24", "private range"), ("10.0.0.0/7", "private range")):
            with pytest.raises(SystemExit):
                sg_tightener.main([*base, "--scanner", bad])
            assert why in capsys.readouterr().err


class TestPortsNarrowed:
    """plan narrows ports as well as sources (narrow_ports, shared with the console's Remediate)."""
    ENIS = [_eni("10.2.0.10", "sg-db")]
    ALL = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}

    @staticmethod
    def _plan(perm, flows, ips=None, **kw):
        return build_plan([_group("sg-db", perm)], ips or sorted({f["src"] for f in flows}), flows=flows,
                          interfaces=TestPortsNarrowed.ENIS, tolerance=0.0, **kw)

    @staticmethod
    def _authorised(plan):
        return {(p["IpProtocol"], p.get("FromPort"), p.get("ToPort"), r.get("CidrIp") or r.get("CidrIpv6"))
                for g in plan["groups"] for p in g["authorise"] for r in p.get("IpRanges", []) + p.get("Ipv6Ranges", [])}

    def test_an_all_traffic_rule_used_only_on_tcp_gets_those_ports(self):
        plan = self._plan(self.ALL, [_flow("10.1.2.3", "10.2.0.10", 1433), _flow("10.1.2.3", "10.2.0.10", 5432)])
        assert self._authorised(plan) == {("tcp", 1433, 1433, "10.1.2.3/32"), ("tcp", 5432, 5432, "10.1.2.3/32")}, \
            "no ICMP: none was seen, and an all-traffic rule would have admitted and logged it"
        assert plan["groups"][0]["revoke"] == [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]
        assert "ports_kept" not in plan["groups"][0]

    def test_an_all_traffic_rule_used_on_tcp_and_udp_gets_a_rule_per_protocol(self):
        plan = self._plan(self.ALL, [_flow("10.1.2.3", "10.2.0.10", 53), _flow("10.1.2.3", "10.2.0.10", 53, "17")])
        assert self._authorised(plan) == {("tcp", 53, 53, "10.1.2.3/32"), ("udp", 53, 53, "10.1.2.3/32")}

    def test_an_all_traffic_rule_that_carried_icmp_stays_all_traffic_narrowed_by_source(self):
        plan = self._plan(self.ALL, [_flow("10.1.2.3", "10.2.0.10", 1433), _flow("10.1.2.3", "10.2.0.10", 0, "1")])
        assert self._authorised(plan) == {("-1", None, None, "10.1.2.3/32")}
        hand = self._plan(self.ALL, [_flow("10.1.2.3", "10.2.0.10", 1433)], ips=["10.1.2.3", "10.1.2.9"])
        assert {k[0] for k in self._authorised(hand)} == {"-1"}, "an address added by hand: no port known, nothing cut"

    def test_a_port_seen_from_ephemeral_up_keeps_the_whole_high_range(self):
        """10.1.2.9 sent to port 50000: a reply to the host, or a service listening there (Windows dynamic RPC),
        which a flow log cannot tell apart. Every replacement keeps TCP from EPHEMERAL up, one range, so either
        still works; the low ports not seen are cut."""
        plan = self._plan(self.ALL, [_flow("10.1.2.3", "10.2.0.10", 1433), _flow("10.1.2.9", "10.2.0.10", 50000)])
        assert self._authorised(plan) == {(p, a, b, s) for s in ("10.1.2.3/32", "10.1.2.9/32") for p, a, b in (
            ("tcp", 1433, 1433), ("tcp", 32768, 65535))}
        tcp = self._plan(_rule(0, "10.0.0.0/8", to_port=65535), [_flow("10.1.2.3", "10.2.0.10", 1433),
                                                                  _flow("10.1.2.3", "10.2.0.10", 50000)])
        assert self._authorised(tcp) == {("tcp", 1433, 1433, "10.1.2.3/32"), ("tcp", 32768, 65535, "10.1.2.3/32")}, \
            "a TCP rule gets no ICMP"
        only = self._plan(self.ALL, [_flow("10.1.2.9", "10.2.0.10", 50000)])
        assert only["groups"] == [] and only["skipped_groups"], "high ports alone: no client seen, the group is held back"

    @staticmethod
    def _ports(plan):
        return {(p, a, b) for p, a, b, _s in TestPortsNarrowed._authorised(plan)}

    def test_narrowed_icmp_is_none_by_default_and_type_3_code_4_when_set(self, monkeypatch):
        flows = [_flow("10.1.2.3", "10.2.0.10", 1433)]
        assert self._ports(self._plan(self.ALL, flows)) == {("tcp", 1433, 1433)}
        monkeypatch.setattr(sg_tightener, "NARROWED_ICMP", (("1", 3, 4),))
        assert self._ports(self._plan(self.ALL, flows)) == {("tcp", 1433, 1433), ("icmp", 3, 4)}
        assert self._ports(self._plan(_rule(0, "10.0.0.0/8", to_port=65535), flows)) == {("tcp", 1433, 1433)}, \
            "a TCP rule gets no ICMP"

    def test_narrow_ports_false_narrows_sources_only(self):
        flows = [_flow("10.1.2.3", "10.2.0.10", 1433)]
        assert self._authorised(self._plan(self.ALL, flows)) == {("tcp", 1433, 1433, "10.1.2.3/32")}
        assert self._authorised(self._plan(self.ALL, flows, narrow_ports=False)) == {("-1", None, None, "10.1.2.3/32")}
        tcp = _rule(1000, "10.0.0.0/8", to_port=2000)
        assert self._authorised(self._plan(tcp, flows, narrow_ports=False)) == {("tcp", 1000, 2000, "10.1.2.3/32")}

    def test_a_tcp_port_range_is_narrowed_inside_itself(self):
        plan = self._plan(_rule(1000, "10.0.0.0/8", to_port=2000), [_flow("10.1.2.3", "10.2.0.10", 1433),
                                                                    _flow("10.1.2.3", "10.2.0.10", 1434)])
        assert self._authorised(plan) == {("tcp", 1433, 1434, "10.1.2.3/32")}
        gaps = [_flow("10.1.2.3", "10.2.0.10", p) for p in range(1001, 1020, 2)]  # 10 ranges: more than MAX_PORT_RANGES
        assert self._authorised(self._plan(_rule(1000, "10.0.0.0/8", to_port=2000), gaps)) == {("tcp", 1000, 2000, "10.1.2.3/32")}

    def test_ports_that_would_take_the_group_past_its_budget_are_left_as_they_are(self):
        flows = [_flow(s, "10.2.0.10", p) for s in ("10.1.2.3", "10.200.0.9") for p in (1433, 5432)]
        fits = self._plan(self.ALL, flows, max_rules=4)  # 2 sources x 2 ports
        assert len(self._authorised(fits)) == 4 and "ports_kept" not in fits["groups"][0]
        (g,) = self._plan(self.ALL, flows, max_rules=2)["groups"]
        assert {(p["IpProtocol"], r["CidrIp"]) for p in g["authorise"] for r in p["IpRanges"]} == {
            ("-1", "10.1.2.3/32"), ("-1", "10.200.0.9/32")}
        assert g["ports_kept"] == "narrowing ports too needs 4 rules, more than the group's budget of 2: narrowed by source only"

    def test_an_ipv6_rule_keeps_its_protocol(self):
        perm = {**self.ALL, "Ipv6Ranges": [{"CidrIpv6": "fd00::/8"}]}
        plan = self._plan(perm, [_flow("10.1.2.3", "10.2.0.10", 1433), _flow("fd00:1::5", "10.2.0.10", 1433)])
        assert self._authorised(plan) == {("tcp", 1433, 1433, "10.1.2.3/32"), ("-1", None, None, "fd00:1::/64")}

    def test_a_replacement_a_kept_rule_already_holds_on_its_new_port_is_not_authorised_again(self):
        """10.1.2.3/32 on TCP 1433 is a narrow rule plan leaves alone. Written again, the authorise would fail
        as a duplicate after the all-traffic rule was revoked."""
        sg = _group("sg-db", self.ALL, _rule(1433, "10.1.2.3/32"))
        plan = build_plan([sg], ["10.1.2.3", "10.1.2.9"], flows=[_flow("10.1.2.3", "10.2.0.10", 1433),
                          _flow("10.1.2.9", "10.2.0.10", 1433)], interfaces=self.ENIS, tolerance=0.0)
        assert self._authorised(plan) == {("tcp", 1433, 1433, "10.1.2.9/32")}

    def test_with_a_floor_a_rule_whose_sources_fill_it_is_still_narrowed_by_port(self):
        """With --min-prefix 23 the source block is the rule's own /23: by source alone the rule would be its own
        replacement and stay. Its ports narrow, so it is replaced."""
        plan = self._plan({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.1.2.0/23"}]},
                          [_flow("10.1.2.3", "10.2.0.10", 1433)], min_prefix=23)
        assert self._authorised(plan) == {("tcp", 1433, 1433, "10.1.2.0/23")}
        assert plan["groups"][0]["revoke"] == [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.1.2.0/23"}]}]

    @pytest.mark.parametrize("max_rules", [2, 3])
    @pytest.mark.parametrize("tolerance", [0.0, 0.3])
    def test_ports_narrowed_onto_another_rule_never_revoke_and_write_it_again(self, max_rules, tolerance):
        """The all-traffic rule's replacement on TCP 1433 can come to exactly the TCP 1433 rule from 10.1.0.0/16.
        Revoked and written again, a change request made from the plan keeps the removal alone (the add is of a
        rule still wanted), and both sources lose the port. That rule stays instead."""
        import sg_db
        flows = [_flow("10.1.0.5", "10.2.0.10", 1433), _flow("10.1.255.5", "10.2.0.10", 1433)]
        plan = build_plan([_group("sg-db", self.ALL, _rule(1433, "10.1.0.0/16"))], ["10.1.0.5", "10.1.255.5"],
                          flows=flows, interfaces=self.ENIS, tolerance=tolerance, max_rules=max_rules)
        changes = sg_db.plan_changes(plan, "111122223333")
        removed, added = ({r for _g, op, r, _d in changes if op == o} for o in ("remove", "add"))
        assert not removed & added, sorted(removed & added)
        assert ("in", "-1", -1, -1, "10.0.0.0/8") in removed

    def test_a_rule_kept_as_another_rules_narrowed_ports_is_not_listed_as_removed(self):
        """The scanner's probes are all 10.1.0.0/16 sent, so no client used TCP 1433 from it, but the TCP 0-65535
        rule's client did: its replacement is exactly that rule, which stays and is no rule removed."""
        flows = [_flow("10.1.0.5", "10.2.0.10", 22), _flow("10.1.255.5", "10.2.0.10", 22), _flow("10.2.0.5", "10.2.0.10", 1433)]
        wide = _rule(0, "10.0.0.0/8", to_port=65535)
        (g,) = build_plan([_group("sg-db", wide, _rule(1433, "10.1.0.0/16"))], sorted({f["src"] for f in flows}),
                          flows=flows, interfaces=self.ENIS, tolerance=0.3, max_rules=2, scanners=["10.1.0.0/16"])["groups"]
        assert g["revoke"] == [wide]
        assert g["removed_without_evidence"] == []

    def test_a_rule_that_stays_counts_against_the_budget_ports_are_fitted_to(self):
        """Budget 3. The TCP 22 /23 is its own replacement under --min-prefix 23 and stays: one rule. With ports
        the all-traffic rule needs three more (three ports), four in all; by source only one more, two.
        Left uncounted, the rule that stays would let the ports through at three."""
        sg = _group("sg-db", {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.4.0.0/14"}]}, _rule(22, "10.1.2.0/23"))
        flows = [_flow("10.1.2.3", "10.2.0.10", 22), _flow("10.1.3.3", "10.2.0.10", 22), _flow("10.5.0.1", "10.2.0.10", 1433),
                 _flow("10.5.0.1", "10.2.0.10", 3306), _flow("10.5.0.1", "10.2.0.10", 5432)]
        (g,) = build_plan([sg], sorted({f["src"] for f in flows}), flows=flows, interfaces=self.ENIS, tolerance=0.0,
                          max_rules=3, min_prefix=23)["groups"]
        assert self._authorised({"groups": [g]}) == {("-1", None, None, "10.5.0.0/23")}
        assert g["ports_kept"].startswith("narrowing ports too needs 4 rules, more than the group's budget of 3")

    def test_ports_are_narrowed_when_source_only_needs_no_fewer_rules(self):
        """Budget 1 (one untouched rule of 2), two TCP ranges each used on one port: by source only it is two
        rules as well, so falling back would give up the ports and save nothing."""
        sg = _group("sg-db", _rule(1000, "10.0.0.0/8", to_port=2000), _rule(3000, "10.0.0.0/8", to_port=4000),
                    _rule(22, "10.9.9.9/32"))
        (g,) = build_plan([sg], ["10.1.2.3"], flows=[_flow("10.1.2.3", "10.2.0.10", 1433), _flow("10.1.2.3", "10.2.0.10", 3306)],
                          interfaces=self.ENIS, tolerance=0.0, max_rules=2)["groups"]
        assert self._authorised({"groups": [g]}) == {("tcp", 1433, 1433, "10.1.2.3/32"), ("tcp", 3306, 3306, "10.1.2.3/32")}
        assert "ports_kept" not in g

    def test_each_rule_gets_the_ports_seen_through_it_not_another_rules(self):
        two = [self.ALL, {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "172.16.0.0/12"}]}]
        plan = build_plan([_group("sg-db", *two)], ["10.1.2.3", "172.16.5.5"], interfaces=self.ENIS, tolerance=0.0,
                          flows=[_flow("10.1.2.3", "10.2.0.10", 1433), _flow("172.16.5.5", "10.2.0.10", 22)])
        assert self._authorised(plan) == {("tcp", 1433, 1433, "10.1.2.3/32"), ("tcp", 22, 22, "172.16.5.5/32")}

    def test_an_approved_scanners_probes_are_no_clients_ports(self):
        flows = [_flow("10.1.2.3", "10.2.0.10", 1433), _flow("10.9.9.9", "10.2.0.10", 22), _flow("10.9.9.9", "10.2.0.10", 3389)]
        plan = self._plan(self.ALL, flows, scanners=["10.9.9.0/24"])
        assert self._authorised(plan) == {("tcp", 1433, 1433, s) for s in ("10.1.2.3/32", "10.9.9.9/32")}
        unnamed = self._plan(self.ALL, flows)
        assert ("tcp", 3389, 3389, "10.1.2.3/32") in self._authorised(unnamed), "not named a scanner: its ports count"
