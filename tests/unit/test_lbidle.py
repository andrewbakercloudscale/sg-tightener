"""Idle load balancers: what each is connected to, whether it carried traffic, and its risk."""

from datetime import datetime, timezone

import sg_lbidle

NOW = 1_796_000_000.0
DAY = 86400


class _Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return self.pages(**kw)


class _Elb:
    def __init__(self, lbs, listeners, tgs, health):
        self.lbs, self.listeners, self.tgs, self.health = lbs, listeners, tgs, health

    def get_paginator(self, op):
        return _Pager({
            "describe_load_balancers": lambda **kw: [{"LoadBalancers": self.lbs}],
            "describe_listeners": lambda **kw: [{"Listeners": self.listeners.get(kw["LoadBalancerArn"], [])}],
            "describe_target_groups": lambda **kw: [{"TargetGroups": self.tgs.get(kw["LoadBalancerArn"], [])}],
        }[op])

    def describe_target_health(self, TargetGroupArn):
        return {"TargetHealthDescriptions": self.health.get(TargetGroupArn, [])}


class _Cw:
    def __init__(self, busy):
        self.busy = busy  # {arn dim: [(day epoch, value)]}

    def get_paginator(self, op):
        def pages(MetricDataQueries, StartTime, EndTime):
            res = []
            for q in MetricDataQueries:
                dim = q["MetricStat"]["Metric"]["Dimensions"][0]["Value"]
                pts = self.busy.get(dim, []) if q["Label"] in ("requests", "flows") else []
                res.append({"Id": q["Id"], "Timestamps": [datetime.fromtimestamp(t, timezone.utc) for t, _ in pts],
                            "Values": [v for _, v in pts]})
            return [{"MetricDataResults": res}]

        return _Pager(pages)


class _Sess:
    def __init__(self, elb, cw):
        self.elb, self.cw = elb, cw

    def client(self, name, **kw):
        return self.elb if name == "elbv2" else self.cw


ARN = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/"
TG = "arn:aws:elasticloadbalancing:eu-west-1:111111111111:targetgroup/"


def _snap():
    return {"instances": {"i-1": {"name": "web-1"}},
            "enis": {"eni-9": {"ips": ["10.0.0.9"], "kind": "EC2 instance", "instance": "i-1", "desc": ""}},
            "groups": {"sg-pub": {"name": "alb-public", "rules": [
                {"proto": "6", "from": 8080, "to": 8080, "cidrs": ["0.0.0.0/0"], "cidrs6": []}]}}}


def test_idle_public_alb_with_healthy_targets_is_high_and_busy_one_is_not_idle():
    lbs = [{"LoadBalancerArn": ARN + "app/quiet/1", "LoadBalancerName": "quiet", "Type": "application",
            "Scheme": "internet-facing", "VpcId": "vpc-1", "SecurityGroups": ["sg-pub"],
            "CreatedTime": datetime.fromtimestamp(NOW - 200 * DAY, timezone.utc)},
           {"LoadBalancerArn": ARN + "net/busy/2", "LoadBalancerName": "busy", "Type": "network",
            "Scheme": "internal", "VpcId": "vpc-1"},
           {"LoadBalancerArn": ARN + "gwy/gw/3", "LoadBalancerName": "gw", "Type": "gateway"}]
    listeners = {ARN + "app/quiet/1": [{"Protocol": "HTTP", "Port": 8080,
                                        "DefaultActions": [{"Type": "forward", "TargetGroupArn": TG + "web/1"}]}]}
    tgs = {ARN + "app/quiet/1": [{"TargetGroupArn": TG + "web/1", "TargetGroupName": "web", "Protocol": "HTTP",
                                  "Port": 8080, "TargetType": "instance"}]}
    health = {TG + "web/1": [{"Target": {"Id": "i-1", "Port": 8080}, "TargetHealth": {"State": "healthy"}}]}
    old = int(NOW) // DAY * DAY - 40 * DAY
    cw = _Cw({"app/quiet/1": [(old, 5.0)], "net/busy/2": [(int(NOW) // DAY * DAY - DAY, 10.0)]})
    got = sg_lbidle.account_lbs(_Sess(_Elb(lbs, listeners, tgs, health), cw), "111111111111",
                                {"eu-west-1": _snap()}, now=NOW)
    assert not got["errors"]
    by = {x["name"]: x for x in got["lbs"]}
    assert set(by) == {"quiet", "busy"}  # gateway load balancers are not listed
    q = by["quiet"]
    assert q["idle"] and q["last_traffic"] == old and q["traffic_lookback"]["requests"] == 5
    assert q["risk"] == "high" and q["targets_healthy"] == 1
    assert q["target_groups"][0]["targets"][0]["name"] == "web-1"
    assert q["listeners"][0]["actions"] == ["forward to web"]
    assert q["open_ports"] == ["8080"] and q["group_names"] == {"sg-pub": "alb-public"}
    assert not by["busy"]["idle"]


def test_rate_levels():
    base = {"scheme": "internal", "type": "application", "targets": 0, "targets_healthy": 0, "listener_ports": [443],
            "listeners": [{"port": 443}], "groups": ["sg-1"], "open_ports": []}
    assert sg_lbidle.rate(base)[0] == "low"
    assert sg_lbidle.rate({**base, "targets": 2, "targets_healthy": 2})[0] == "medium"
    assert sg_lbidle.rate({**base, "scheme": "internet-facing"})[0] == "medium"
    assert sg_lbidle.rate({**base, "scheme": "internet-facing", "targets": 1, "targets_healthy": 1})[0] == "high"
    assert sg_lbidle.rate({**base, "scheme": "internet-facing", "listener_ports": [22]})[0] == "high"


def test_ip_target_named_from_interface():
    t = sg_lbidle._name_target({"Id": "10.0.0.9"}, "ip", _snap())
    assert t["name"] == "web-1" and t["what"] == "EC2 instance"
    assert sg_lbidle._name_target({"Id": "192.0.2.1"}, "ip", _snap())["what"].startswith("IP outside")


def test_a_public_ipv4_range_of_a_16_or_wider_is_open_like_0_0_0_0_0():
    snap = {"groups": {"sg-1": {"rules": [
        {"proto": "6", "from": 443, "to": 443, "cidrs": ["41.0.0.0/8"]},
        {"proto": "6", "from": 8443, "to": 8443, "cidrs": ["41.0.0.0/17"]}]}}}
    assert sg_lbidle._open_ports(["sg-1"], snap) == ["443"]
