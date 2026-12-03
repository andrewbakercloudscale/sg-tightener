"""Idle load balancers: application and network load balancers that carried no traffic, what they are connected
to (listeners, target groups, the targets behind them and their health), and how risky leaving each one is.

Traffic is CloudWatch's own count, a day at a time for the last LOOKBACK days: RequestCount and ProcessedBytes for
an application load balancer, NewFlowCount and ProcessedBytes for a network one. CloudWatch writes nothing for a
day with no traffic, so a missing day is a quiet day. Idle means nothing at all in the last IDLE_DAYS days.

Read only: elasticloadbalancing Describe* and cloudwatch:GetMetricData. The snapshot from the account's flow-log
read names the targets (instance names, the interface behind an IP target) and the load balancers' security group
rules, so nothing else is asked of AWS.
"""

from __future__ import annotations

import time
from datetime import datetime

import sg_tightener

IDLE_DAYS = 14
LOOKBACK = 90  # days of daily traffic asked for: says when an idle one was last used
HOURLY_USD = 0.0225  # the fixed hourly charge of an ALB or NLB in us-east-1; most regions charge a little more
MONTH_HOURS = 730
WEB_PORTS = {80, 443}

METRICS = {"application": ("AWS/ApplicationELB", (("RequestCount", "requests"), ("ProcessedBytes", "bytes"))),
           "network": ("AWS/NetworkELB", (("NewFlowCount", "flows"), ("ProcessedBytes", "bytes")))}  # fmt: skip


def _dim(arn: str) -> str:
    """The load balancer as CloudWatch names it: app/name/id or net/name/id."""
    return arn.split(":loadbalancer/", 1)[-1]


def _pages(client, op: str, key: str, **kw) -> list:
    import sg_review

    out = []
    for page in sg_review.with_backoff(lambda: list(client.get_paginator(op).paginate(**kw))):
        out += page.get(key, [])
    return out


def traffic(cw, lbs: list[dict], now: float) -> dict:
    """{arn: {"days": [{t, <metric>: n}], "total": {<metric>: n}, "last": epoch of the last day with traffic}}
    for these load balancers, a day at a time over LOOKBACK days."""
    import sg_review

    end = int(now) // 86400 * 86400 + 86400
    start = end - LOOKBACK * 86400
    out: dict = {}
    for i in range(0, len(lbs), 100):  # get_metric_data takes 500 queries: two metrics each
        batch, qs = lbs[i : i + 100], []
        for j, lb in enumerate(batch):
            ns, mets = METRICS[lb["Type"]]
            for k, (m, short) in enumerate(mets):
                qs.append({"Id": f"m{j}_{k}", "Label": short, "ReturnData": True,
                           "MetricStat": {"Metric": {"Namespace": ns, "MetricName": m,
                                                     "Dimensions": [{"Name": "LoadBalancer", "Value": _dim(lb["LoadBalancerArn"])}]},
                                          "Period": 86400, "Stat": "Sum"}})  # fmt: skip
        got: dict[str, dict] = {}
        pages = sg_review.with_backoff(lambda qs=qs: list(cw.get_paginator("get_metric_data").paginate(
            MetricDataQueries=qs, StartTime=start, EndTime=end)))  # fmt: skip
        for page in pages:
            for res in page.get("MetricDataResults", []):
                d = got.setdefault(res["Id"], {})
                for t, v in zip(res.get("Timestamps", []), res.get("Values", [])):
                    day = int(t.timestamp()) // 86400 * 86400
                    d[day] = d.get(day, 0) + v
        for j, lb in enumerate(batch):
            _, mets = METRICS[lb["Type"]]
            days = []
            for t in range(start, end, 86400):
                row = {"t": t}
                for k, (_, short) in enumerate(mets):
                    row[short] = int(got.get(f"m{j}_{k}", {}).get(t, 0))
                days.append(row)
            busy = [d["t"] for d in days if any(d[s] for _, s in mets)]
            recent = [d for d in days if d["t"] >= end - IDLE_DAYS * 86400]
            out[lb["LoadBalancerArn"]] = {
                "days": days[-IDLE_DAYS:],
                "total": {s: sum(d[s] for d in recent) for _, s in mets},
                "total_lookback": {s: sum(d[s] for d in days) for _, s in mets},
                "last": busy[-1] if busy else None}  # fmt: skip
    return out


def _name_target(t: dict, kind: str, snap: dict) -> dict:
    """A target as people know it: an instance's Name tag, the interface behind an IP, a Lambda's name."""
    tid = t.get("Id", "")
    if kind == "instance":
        inst = (snap.get("instances") or {}).get(tid) or {}
        return {"id": tid, "name": inst.get("name", ""), "what": "EC2 instance"}
    if kind == "ip":
        for eid, e in (snap.get("enis") or {}).items():
            if tid in (e.get("ips") or []):
                inst = (snap.get("instances") or {}).get(e.get("instance") or "") or {}
                return {"id": tid, "name": inst.get("name") or e.get("desc") or eid, "what": e.get("kind") or "interface"}
        return {"id": tid, "name": "", "what": "IP outside this account's VPCs" if tid else "IP"}
    if kind == "lambda":
        return {"id": tid, "name": tid.rsplit(":", 1)[-1], "what": "Lambda function"}
    if kind == "alb":
        return {"id": tid, "name": tid.split("/")[-2] if "/" in tid else tid, "what": "application load balancer"}
    return {"id": tid, "name": "", "what": kind}


def _open_ports(groups: list[str], snap: dict) -> list[str]:
    """The ports these security groups open to the whole internet (0.0.0.0/0, ::/0 or a public IPv4 /16 or wider)."""
    out = []
    for gid in groups:
        for r in ((snap.get("groups") or {}).get(gid) or {}).get("rules") or []:
            if any(map(sg_tightener.wide_public_v4, r.get("cidrs") or [])) or "::/0" in (r.get("cidrs6") or []) or r.get("any6"):
                p = "all" if r.get("proto") == "-1" else str(r["from"]) if r.get("from") == r.get("to") else f"{r.get('from')}-{r.get('to')}"
                if p not in out:
                    out.append(p)
    return out


def rate(lb: dict) -> tuple[str, list[str]]:
    """(high, medium or low, the reasons) for leaving an idle load balancer in place.

    High: it faces the internet and still leads somewhere (healthy targets), or it listens to everyone on a port
    other than 80 and 443. Medium: it faces the internet with nothing healthy behind it (one registration from
    live), or it is internal with healthy targets (an unwatched path into running servers). Low: internal, nothing
    healthy behind it: only the cost."""
    why = []
    public = lb["scheme"] == "internet-facing"
    healthy = lb["targets_healthy"]
    odd = sorted({p for p in lb["listener_ports"] if p not in WEB_PORTS})
    open_all = lb.get("open_ports") or []
    if public:
        why.append("faces the internet")
    if healthy:
        why.append(f"{healthy} healthy target{'s' if healthy != 1 else ''} behind it")
    elif lb["targets"]:
        why.append(f"{lb['targets']} target{'s' if lb['targets'] != 1 else ''} registered, none healthy")
    else:
        why.append("no targets registered")
    if public and odd:
        why.append(f"listens on {', '.join(map(str, odd))}, not just 80/443")
    if public and lb["type"] == "network" and not lb["groups"]:
        why.append("network load balancer without a security group: its targets' groups are the only filter")
    if open_all:
        why.append(f"security group open to everyone on {', '.join(open_all)}")
    if not lb["listeners"]:
        why.append("no listeners")
    if public and (healthy or (odd and lb["listeners"])):
        return "high", why
    if public or healthy:
        return "medium", why
    return "low", why


def account_lbs(sess, account: str, regions: dict, now: float | None = None, stop=None) -> dict:
    """{"lbs": [...], "errors": [...]} for every ALB and NLB in these regions ({region: snapshot}), idle or not."""
    import sg_review

    now = now or time.time()
    lbs_out, errors = [], []
    for region, snap in sorted(regions.items()):
        if stop is not None and stop.is_set():
            break
        try:
            elb = sess.client("elbv2", region_name=region, config=sg_review.BOTO_CONFIG)
            cw = sess.client("cloudwatch", region_name=region, config=sg_review.BOTO_CONFIG)
            lbs = [x for x in _pages(elb, "describe_load_balancers", "LoadBalancers") if x.get("Type") in METRICS]
            if not lbs:
                continue
            seen = traffic(cw, lbs, now)
            for lb in lbs:
                arn = lb["LoadBalancerArn"]
                listeners, tgs = [], []
                try:
                    for ls in _pages(elb, "describe_listeners", "Listeners", LoadBalancerArn=arn):
                        acts = []
                        for a in ls.get("DefaultActions") or []:
                            if a.get("Type") == "forward":
                                arns = [a["TargetGroupArn"]] if a.get("TargetGroupArn") else [
                                    g["TargetGroupArn"] for g in (a.get("ForwardConfig") or {}).get("TargetGroups") or []]
                                acts.append("forward to " + ", ".join(x.split("/")[-2] for x in arns))
                            elif a.get("Type") == "redirect":
                                rc = a.get("RedirectConfig") or {}
                                acts.append(f"redirect to {rc.get('Protocol', '#{protocol}')}:{rc.get('Port', '#{port}')}")
                            elif a.get("Type") == "fixed-response":
                                acts.append(f"fixed response {(a.get('FixedResponseConfig') or {}).get('StatusCode', '')}")
                            else:
                                acts.append(a.get("Type", ""))
                        listeners.append({"protocol": ls.get("Protocol", ""), "port": ls.get("Port"), "actions": acts})
                    for tg in _pages(elb, "describe_target_groups", "TargetGroups", LoadBalancerArn=arn):
                        kind = tg.get("TargetType", "instance")
                        health = sg_review.with_backoff(lambda tg=tg, elb=elb: elb.describe_target_health(
                            TargetGroupArn=tg["TargetGroupArn"]))["TargetHealthDescriptions"]  # fmt: skip
                        targets = [{**_name_target(h["Target"], kind, snap), "port": h["Target"].get("Port"),
                                    "health": (h.get("TargetHealth") or {}).get("State", ""),
                                    "reason": (h.get("TargetHealth") or {}).get("Reason", "")} for h in health]  # fmt: skip
                        tgs.append({"name": tg.get("TargetGroupName", ""), "protocol": tg.get("Protocol", ""),
                                    "port": tg.get("Port"), "type": kind, "targets": targets})
                except Exception as exc:  # noqa: BLE001 - the load balancer is still listed, without what it leads to
                    errors.append(f"{region} {lb.get('LoadBalancerName')}: {sg_review.describe_error(exc)[:200]}")
                t = seen.get(arn) or {"days": [], "total": {}, "total_lookback": {}, "last": None}
                created = lb.get("CreatedTime")
                created = created.timestamp() if isinstance(created, datetime) else None
                all_t = [x for g in tgs for x in g["targets"]]
                row = {"arn": arn, "name": lb.get("LoadBalancerName", ""), "type": lb["Type"], "region": region,
                       "scheme": lb.get("Scheme", ""), "vpc": lb.get("VpcId", ""), "dns": lb.get("DNSName", ""),
                       "state": (lb.get("State") or {}).get("Code", ""), "created": created,
                       "groups": lb.get("SecurityGroups") or [],
                       "group_names": {g: ((snap.get("groups") or {}).get(g) or {}).get("name", "") for g in lb.get("SecurityGroups") or []},
                       "listeners": listeners, "listener_ports": sorted({x["port"] for x in listeners if x["port"]}),
                       "target_groups": tgs, "targets": len(all_t),
                       "targets_healthy": sum(1 for x in all_t if x["health"] == "healthy"),
                       "open_ports": _open_ports(lb.get("SecurityGroups") or [], snap),
                       "traffic": t["total"], "traffic_lookback": t["total_lookback"], "days": t["days"],
                       "last_traffic": t["last"]}  # fmt: skip
                row["idle"] = not any(t["total"].values())
                row["new"] = bool(created and now - created < IDLE_DAYS * 86400)
                row["cost_month"] = round(HOURLY_USD * MONTH_HOURS, 2)
                row["risk"], row["why"] = rate(row)
                lbs_out.append(row)
        except Exception as exc:  # noqa: BLE001 - one region out of reach leaves the others
            errors.append(f"{region}: {sg_review.describe_error(exc)[:200]}")
    return {"lbs": lbs_out, "errors": errors, "at": now}


def lb_regions(doc: dict) -> dict:
    """{region: snapshot} for the regions of a read that have a load balancer's interface."""
    return {r: x.get("snapshot") or {} for r, x in (doc or {}).get("regions", {}).items()
            if any(e.get("kind") == "load balancer" for e in ((x.get("snapshot") or {}).get("enis") or {}).values())}  # fmt: skip
