"""Exposure and hygiene: reachability, IPv6, outbound, and group hygiene checks on the snapshot."""

import time

import pytest

import sg_ipintel as ipintel
import sg_review
import sg_store
import sg_review_demo
from sg_review import internet_path, posture_findings


def rule(proto="6", lo=22, hi=22, cidrs=(), v6=(), refs=(), xrefs=()):
    return {"proto": proto, "from": lo, "to": hi, "cidrs": list(cidrs), "descs": {}, "pls": [], "refs": list(refs),
            "any6": "::/0" in v6, "cidrs6": list(v6), "xrefs": list(xrefs)}


def eni(groups, subnet="subnet-pub", public="", ipv6=(), kind="EC2 instance"):
    return {"ips": ["10.0.1.5"], "prefixes": [], "groups": groups, "subnet": subnet, "vpc": "vpc-1", "kind": kind,
            "desc": "", "instance": "", "public": public, "ipv6": list(ipv6)}


def doc(groups, enis, routes=None, nacls=None, stale=()):
    for g in groups.values():
        g.setdefault("vpc", "vpc-1")
        g.setdefault("tag", "")
        g.setdefault("owner", "123456789012")
        g.setdefault("egress", [rule("-1", 0, 65535, ["0.0.0.0/0"])])
    routes = routes if routes is not None else {
        "read": True, "subnets": {"subnet-pub": {"igw4": True, "igw6": True, "table": "rtb-1"}},
        "main": {"vpc-1": {"igw4": False, "igw6": False, "table": "rtb-main"}}}
    snap = {"groups": groups, "enis": enis, "routes": routes, "nacls": nacls or {}, "stale": list(stale)}
    return {"account": "123456789012", "regions": {"eu-west-1": {"snapshot": snap}}}


def keys(items):
    return sorted((it["key"], it["sev"]) for it in items)


def test_open_ssh_on_a_public_routed_instance_is_critical_with_the_revoke():
    d = doc({"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}},
            {"eni-1": eni(["sg-1"], public="198.51.100.9")})
    (it,) = [i for i in posture_findings(d, {("eni-1", "6", 22): {"1.2.3.4"}}) if i["key"] == "exposed"]
    assert it["sev"] == "critical" and it["kind"] == "posture" and it["area"] == "exposure"
    assert "198.51.100.9" in it["reason"] and "1 internet source(s)" in it["reason"]
    assert it["cli"] == ("python sg_db.py exec --reason 'sg_review: remove tcp 22 from 0.0.0.0/0' -- "
                         "aws ec2 revoke-security-group-ingress --region eu-west-1 --group-id sg-1 "
                         "--ip-permissions 'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]'")


def test_no_public_address_or_no_igw_route_or_a_nacl_deny_is_latent_not_exposed():
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}}
    private = posture_findings(doc(g, {"eni-1": eni(["sg-1"])}))
    assert keys(private) == [("latent-open", "low")] and "no public IP address" in private[0]["reason"]
    assert "Widening the network ACL" not in private[0]["reason"] and "later exposes it" in private[0]["reason"]
    unrouted = posture_findings(doc(g, {"eni-1": eni(["sg-1"], subnet="subnet-app", public="198.51.100.9")}))
    assert "internet gateway" in unrouted[0]["reason"] and unrouted[0]["key"] == "latent-open"
    nacl = {"subnet-pub": {"id": "acl-1", "entries": [
        {"n": 50, "proto": "6", "allow": False, "cidr": "0.0.0.0/0", "from": 22, "to": 22}]}}
    denied = posture_findings(doc(g, {"eni-1": eni(["sg-1"], public="198.51.100.9")}, nacls=nacl))
    assert "acl-1 rule 50" in denied[0]["reason"] and denied[0]["key"] == "latent-open"


def test_route_tables_not_read_means_unknown_not_safe():
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}}
    d = doc(g, {"eni-1": eni(["sg-1"], public="198.51.100.9")}, routes={"read": False, "subnets": {}, "main": {}})
    (it,) = posture_findings(d)
    assert it["key"] == "latent-open" and "could not be checked" in it["reason"]


def test_public_load_balancer_on_443_is_not_flagged_but_an_instance_on_443_is_low():
    g = {"sg-1": {"name": "web", "rules": [rule(lo=443, hi=443, cidrs=["0.0.0.0/0"])]}}
    assert posture_findings(doc(g, {"eni-1": eni(["sg-1"], public="1.1.1.1", kind="load balancer")})) == []
    assert keys(posture_findings(doc(g, {"eni-1": eni(["sg-1"], public="1.1.1.1")}))) == [("exposed", "low")]


def test_ipv6_any_reaches_an_instance_with_an_ipv6_address_even_when_ipv4_is_narrow():
    g = {"sg-1": {"name": "sftp", "rules": [rule(cidrs=["203.0.113.0/24"], v6=["::/0"])]}}
    (it,) = posture_findings(doc(g, {"eni-1": eni(["sg-1"], ipv6=["2a05:d018::40"])}))
    assert it["key"] == "exposed" and it["sev"] == "critical" and it["v6"]
    assert "Ipv6Ranges=[{CidrIpv6=::/0}]" in it["cli"]


def test_ipv6_any_with_no_ipv6_address_is_medium_latent_and_wide_global_ranges_are_flagged():
    g = {"sg-1": {"name": "sftp", "rules": [rule(v6=["::/0", "2c0f:fb50::/32", "fd00::/8", "2a05:d018::/48"])]}}
    items = posture_findings(doc(g, {"eni-1": eni(["sg-1"])}))
    assert keys(items) == [("latent-open", "medium"), ("v6-wide", "medium")]
    (wide,) = [i for i in items if i["key"] == "v6-wide"]
    assert wide["source"] == "2c0f:fb50::/32"  # ULA fd00::/8 and a /48 are not "wide global"


def test_default_group_in_use_cross_account_trust_and_stale_references():
    groups = {
        "sg-d": {"name": "default", "rules": [rule("-1", 0, 65535, refs=["sg-d"]), rule(lo=22, hi=22, cidrs=["10.0.0.0/8"])]},
        "sg-db": {"name": "db", "rules": [rule(lo=5432, hi=5432, refs=["sg-x"],
                                               xrefs=[{"group": "sg-x", "account": "444455556666", "peering": ""}]),
                                          rule(lo=5432, hi=5432, refs=["sg-y"],
                                               xrefs=[{"group": "sg-y", "account": "123456789012", "peering": ""}])]},
    }
    stale = [{"group": "sg-db", "name": "db", "vpc": "vpc-1", "direction": "in", "proto": "6", "from": 8443,
              "to": 8443, "ref": "sg-gone", "account": "123456789012", "peering": ""}] * 2
    items = posture_findings(doc(groups, {"eni-1": eni(["sg-d"]), "eni-2": eni(["sg-db"])}, stale=stale))
    assert keys(items) == [("cross-account", "medium"), ("default-group", "medium"), ("stale-ref", "low")]
    (x,) = [i for i in items if i["key"] == "cross-account"]
    assert "444455556666" in x["title"] and "UserIdGroupPairs=[{GroupId=sg-x}]" in x["cli"]
    (s,) = [i for i in items if i["key"] == "stale-ref"]
    assert "FromPort=8443" in s["cli"]
    # AWS gives a stale ICMP rule its own type and code: the revoke names them, not all ICMP
    ping = {**stale[0], "direction": "out", "proto": "icmp", "from": 8, "to": -1}
    every = {**stale[0], "group": "sg-d", "proto": "icmp", "from": -1, "to": -1}
    got = {i["group"]: i["cli"] for i in posture_findings(doc(groups, {}, stale=[ping, every])) if i["key"] == "stale-ref"}
    assert "revoke-security-group-egress" in got["sg-db"]
    assert "'IpProtocol=icmp,FromPort=8,ToPort=-1,UserIdGroupPairs=[{GroupId=sg-gone}]'" in got["sg-db"]
    assert "'IpProtocol=icmp,FromPort=-1,ToPort=-1,UserIdGroupPairs=[{GroupId=sg-gone}]'" in got["sg-d"]


def test_default_group_with_only_its_self_reference_and_unused_is_quiet():
    groups = {"sg-d": {"name": "default", "rules": [rule("-1", 0, 65535, refs=["sg-d"])]}}
    assert posture_findings(doc(groups, {})) == []


def test_shared_tiers_and_unused_open_groups():
    groups = {"sg-s": {"name": "shared", "rules": []},
              "sg-u": {"name": "spare", "rules": [rule(lo=3389, hi=3389, cidrs=["0.0.0.0/0"])]}}
    enis = {"eni-1": eni(["sg-s"], subnet="subnet-app"), "eni-2": eni(["sg-s"], subnet="subnet-app", kind="RDS database")}
    found = keys(posture_findings(doc(groups, enis)))
    assert ("shared-tiers", "low") in found and ("unused-open", "low") in found
    assert ("egress-open", "low") in found  # the database's outbound is open, and outbound was not read


def test_egress_fit_from_observed_destinations_and_tor_reported_on_its_own():
    groups = {"sg-a": {"name": "app", "rules": []}}
    enis = {"eni-1": eni(["sg-a"], subnet="subnet-app")}
    seen = {"eni-1": {("6", 5432): {"10.0.4.20": 100}, ("6", 443): {"52.218.48.10": 30}, ("6", 9001): {"185.220.101.33": 4}}}

    def lab(ip):
        return {"cat": "internet", "group": "anon", "name": "Tor exit"} if ip.startswith("185.") else {"cat": "aws"}

    items = posture_findings(doc(groups, enis), egress_seen=seen, lab=lab)
    assert keys(items) == [("egress-bad", "high"), ("egress-fit", "medium")]
    fit = next(i for i in items if i["key"] == "egress-fit")
    assert {(f["port"], tuple(f["cidrs"])) for f in fit["fit"]} == {(5432, ("10.0.4.20/32",)), (443, ("52.218.48.10/32",))}
    assert "9001" not in fit["cli"] and "revoke-security-group-egress" in fit["cli"]
    assert "authorize-security-group-egress" in fit["cli"]
    bad = next(i for i in items if i["key"] == "egress-bad")
    assert bad["dests"] == ["185.220.101.33"] and "Tor exit" in bad["reason"]


@pytest.mark.parametrize("st, more, why", [("ok", {"ecut": 1}, "row limit"), ("cut", {}, "row limit"), ("failed", {}, "1.0 hours failed to read"), ("ok", {}, "")])
def test_outbound_is_not_fitted_while_destinations_can_be_missing(st, more, why):
    """The Outbound page left such a rule as it is, but this finding still came with the commands, and went to Security Hub."""
    d = doc({"sg-a": {"name": "app", "rules": []}}, {"eni-1": eni(["sg-a"], subnet="subnet-app")})
    d["chunks"] = [{"r": "eu-west-1", "s": n * 3600, "e": (n + 1) * 3600, "st": st if n == 1 else "ok", "egr": [], **(more if n == 1 else {})} for n in range(3)]
    (it,) = posture_findings(d, egress_seen={"eni-1": {("6", 5432): {"10.0.4.20": 100}}}, lab=lambda ip: {"cat": "internal"})
    assert it["key"] == "egress-fit" and it["sev"] == ("low" if why else "medium") and bool(it["cli"]) is not bool(why)
    assert why in it["action"] and ("Left as it is" in it["action"]) is bool(why) and bool(it["fit"]) is not bool(why)


def test_many_web_destinations_keep_443_open():
    groups = {"sg-a": {"name": "app", "rules": []}}
    seen = {"eni-1": {("6", 443): {f"52.0.0.{i}": 1 for i in range(20)}}}
    items = posture_findings(doc(groups, {"eni-1": eni(["sg-a"], subnet="subnet-app")}), egress_seen=seen,
                             lab=lambda ip: {"cat": "internet"})
    (fit,) = items
    assert fit["fit"][0]["cidrs"] == ["0.0.0.0/0"]


def test_internet_path_reasons():
    r = rule(cidrs=["0.0.0.0/0"])
    d = doc({}, {})["regions"]["eu-west-1"]["snapshot"]
    assert internet_path(d, eni([], public="1.1.1.1"), r) == (True, "1.1.1.1 is public and routed to an internet gateway")
    assert internet_path(d, eni([]), r, v6=True)[0] is False

@pytest.fixture
def tor_list(tmp_path):
    """The demo's Tor relay on the Tor exit list, whatever lists this computer has downloaded."""
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    sg_store.File(tmp_path / "ipintel" / "tor.json").write_text('["185.220.101.33"]')
    yield
    ipintel.set_data_dir(old)


def test_demo_shows_every_area_and_joins_needs_attention(tor_list):
    rep = sg_review.build(sg_review_demo.build_doc(sg_review_demo.ACCOUNT, time.time(), 30), "1m",
                          internal=sg_review_demo.INTERNAL, names=None)
    areas = {p["area"] for p in rep["posture"]}
    assert areas == {"exposure", "ipv6", "egress", "hygiene"}
    att = {(a["kind"], a["key"]) for a in rep["attention"]}
    assert ("posture", "exposed") in att and ("posture", "egress-bad") in att
    assert rep["summary"]["posture"]["critical"] == 2
    assert rep["egress_read"]["on"] and rep["egress_read"]["slices"] > 0


def test_the_report_says_how_many_of_its_hours_were_read_with_outbound():
    doc = sg_review_demo.build_doc(sg_review_demo.ACCOUNT, time.time(), 7)
    chunks = sorted(doc["chunks"], key=lambda c: c["s"])
    for c in chunks[:-5]:
        del c["egr"]
    chunks[-5]["gone"] = chunks[-4]["noegr"] = 1  # no outbound query answered for these
    got = sg_review.build(doc, "7d", internal=sg_review_demo.INTERNAL, names=None)["egress_read"]
    assert got["slices"] == 3 and got["hours"] == sg_review._hours(chunks[-3:]) < got["of"] / 10 and got["full"] == 0
    chunks[-1]["ecut"] = chunks[-2]["ecut"] = 1
    got = sg_review.build(doc, "7d", internal=sg_review_demo.INTERNAL, names=None)["egress_read"]
    assert got["slices"] == 3 and got["full"] == sg_review._hours(chunks[-2:]), "said to be read, and nothing of what is missing"


def test_egress_query_uses_flow_direction_or_the_vpc_ranges():
    with_dir = sg_review.DEFAULT_FORMAT + " ${flow-direction}"
    q = sg_review.egress_query(with_dir, ["10.0.0.0/16"])
    assert 'f_flow_direction = "egress"' in q and f"f_dstport < {sg_review.EPHEMERAL}" in q and 'f_action = "ACCEPT"' in q
    q = sg_review.egress_query(None, ["10.0.0.0/16"])
    assert 'isIpv4InSubnet(f_srcaddr, "10.0.0.0/16")' in q
    assert sg_review.egress_query(None, []) is None  # cannot tell outbound from inbound


def test_read_chunk_runs_the_outbound_query_only_when_asked(monkeypatch):
    calls = []

    def fake(logs, groups, query, s, e, cancelled=None, **kw):
        calls.append(query)
        if "sum(f_bytes)" not in query:  # the outbound query
            return [{"src": "10.0.1.5", "dst": "52.1.1.1", "eni": "eni-1", "proto": "6", "dport": "443", "flows": "3"}], 10, "Complete"
        return [], 10, "Complete"

    monkeypatch.setattr(sg_review, "run_query", fake)
    qs = [{"format": sg_review.DEFAULT_FORMAT, "groups": ["g"]}]
    (c,) = sg_review.read_chunk(None, "eu-west-1", 0, 3600, qs, ["10.0.0.0/16"])
    assert "egr" not in c and len(calls) == 1, "one scan of the log per slice"
    (c,) = sg_review.read_chunk(None, "eu-west-1", 0, 3600, qs, ["10.0.0.0/16"], egress=True)
    assert c["egr"] == [["10.0.1.5", "52.1.1.1", "eni-1", "6", 443, 3]] and c["b"] == 20


def test_the_worst_external_rules_come_first():
    import sg_review

    def rule(src, never_ext, enis=1, risky=False):
        return {"gname": src, "group": "sg-1", "region": "eu-west-1", "ports": "tcp 22", "source": src,
                "never_ext": never_ext, "enis": enis, "pc": {"risky": risky, "svc": "SSH" if risky else ""}}

    rules = [rule("100.0.0.0/17", 12_582, enis=6), rule("0.0.0.0/0", 0), rule("10.0.0.0/8", 0),
             rule("0.0.0.0/0", 0, risky=True), rule("13.0.0.0/17", 16_777, enis=2)]
    got = sg_review._external_rules(rules)
    assert [(x["source"], x["risky"]) for x in got] == [("0.0.0.0/0", True), ("0.0.0.0/0", False),
                                                        ("100.0.0.0/17", False), ("13.0.0.0/17", False)]
    assert got[0]["open"] and got[0]["service"] == "SSH" and not got[2]["open"]
    (wide,) = sg_review._external_rules([rule("41.0.0.0/8", 0)])
    assert wide["open"], "a public /16 or wider is as open as 0.0.0.0/0"


def _posture_doc(perm, entries):
    g = {"sg-1": {"name": "admin", "vpc": "vpc-1", "tag": "", "owner": "123456789012",
                  "rules": [sg_review._rule(perm)], "egress": []}}
    e = {"eni-1": {"ips": ["10.0.1.5"], "prefixes": [], "groups": ["sg-1"], "subnet": "subnet-pub", "vpc": "vpc-1",
                   "kind": "EC2 instance", "desc": "", "instance": "", "public": "198.51.100.9", "ipv6": []}}
    routes = {"read": True, "subnets": {"subnet-pub": {"igw4": True, "igw6": True, "table": "rtb-1"}}, "main": {}}
    nacls = {"subnet-pub": {"id": "acl-1", "entries": entries, "entries6": []}}
    snap = {"groups": g, "enis": e, "routes": routes, "nacls": nacls, "stale": []}
    return {"account": "123456789012", "regions": {"eu-west-1": {"snapshot": snap}}}


# the shape snapshot() builds from describe_network_acls: allow tcp 22, then the default deny
_SSH_ONLY = [{"n": 100, "proto": "6", "allow": True, "cidr": "0.0.0.0/0", "from": 22, "to": 22},
             {"n": 32767, "proto": "-1", "allow": False, "cidr": "0.0.0.0/0", "from": 0, "to": 65535}]


def _exposure(d):
    return sorted((i["key"], i["sev"]) for i in sg_review.posture_findings(d) if i["key"] in ("exposed", "latent-open"))


def test_all_traffic_behind_an_ssh_only_acl_is_exposed():
    perm = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    assert _exposure(_posture_doc(perm, _SSH_ONLY)) == [("exposed", "critical")]


def test_tcp_all_ports_behind_an_ssh_only_acl_is_exposed():
    perm = {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    assert _exposure(_posture_doc(perm, _SSH_ONLY)) == [("exposed", "critical")]


def test_ssh_behind_an_acl_denying_ssh_stays_latent():
    perm = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    deny = [{"n": 50, "proto": "6", "allow": False, "cidr": "0.0.0.0/0", "from": 22, "to": 22}]
    assert _exposure(_posture_doc(perm, deny))[0][0] == "latent-open"


def test_a_range_is_exposed_between_ports_the_acl_denies():
    # an ACL that blocks SSH and RDP and allows the rest, as snapshot() reads it
    acl = [{"n": 100, "proto": "6", "allow": False, "cidr": "0.0.0.0/0", "from": 22, "to": 22},
           {"n": 110, "proto": "6", "allow": False, "cidr": "0.0.0.0/0", "from": 3389, "to": 3389},
           {"n": 200, "proto": "-1", "allow": True, "cidr": "0.0.0.0/0", "from": 0, "to": 65535},
           {"n": 32767, "proto": "-1", "allow": False, "cidr": "0.0.0.0/0", "from": 0, "to": 65535}]
    perm = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    assert _exposure(_posture_doc(perm, acl)) == [("exposed", "critical")]


def test_a_public_ipv4_range_of_a_16_or_wider_is_as_open_as_0_0_0_0_0():
    def found(cidrs, public="198.51.100.9", members=True):
        g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=cidrs)]}}
        return keys(posture_findings(doc(g, {"eni-1": eni(["sg-1"] if members else [], public=public)})))

    assert found(["0.0.0.0/1", "128.0.0.0/1"]) == [("exposed", "critical")] * 2  # the whole internet, in halves
    assert found(["41.0.0.0/8"]) == found(["41.0.0.0/16"]) == [("exposed", "critical")]
    assert found(["41.0.0.0/8"], public="") == [("latent-open", "low")]
    # narrower than a /16, or never on the internet: no exposure
    for c in ("41.0.0.0/17", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "198.18.0.0/15", "224.0.0.0/4"):
        assert found([c]) == [], c
    assert found(["0.0.0.0/1"], members=False) == [("latent-open", "low"), ("unused-open", "low")]
    assert found(["100.64.0.0/10"], members=False) == []


def test_the_acl_is_checked_for_an_address_the_wide_rule_lets_in():
    def found(cidr, *entries):
        acl = {"subnet-pub": {"id": "acl-1", "entries": [
            {"n": n, "proto": "-1", "allow": allow, "cidr": c, "from": 0, "to": 65535} for n, allow, c in entries]}}
        g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=[cidr])]}}
        return keys(posture_findings(doc(g, {"eni-1": eni(["sg-1"], public="198.51.100.9")}, nacls=acl)))

    # 8.8.8.8 is outside both ranges: the ACL is asked about an address the rule lets in
    assert found("41.0.0.0/8", (10, True, "41.0.0.0/8"), (100, False, "0.0.0.0/0")) == [("exposed", "critical")]
    assert found("41.0.0.0/8", (10, False, "41.0.0.0/8"), (100, True, "0.0.0.0/0")) == [("latent-open", "low")]
    assert found("128.0.0.0/1", (10, False, "0.0.0.0/1"), (100, True, "0.0.0.0/0")) == [("exposed", "critical")]
    # a deny on part of the range leaves the rest let in
    assert found("41.0.0.0/8", (5, False, "41.0.0.0/24"), (100, True, "0.0.0.0/0")) == [("exposed", "critical")]
    assert found("0.0.0.0/0", (5, False, "8.8.8.0/24"), (100, True, "0.0.0.0/0")) == [("exposed", "critical")]
    # what the ACL lets in must be on the internet: private space is not, 11.0.0.0/8 is
    assert found("0.0.0.0/0", (10, True, "10.0.0.0/8"), (100, False, "0.0.0.0/0")) == [("latent-open", "low")]
    assert found("0.0.0.0/0", (10, True, "10.0.0.0/7"), (100, False, "0.0.0.0/0")) == [("exposed", "critical")]
    # an ACL letting in an office's address, or anything short of a /16 of the internet, is not the internet
    assert found("0.0.0.0/0", (10, True, "203.0.113.7/32"), (100, False, "0.0.0.0/0")) == [("latent-open", "low")]
    assert found("0.0.0.0/0", (10, True, "41.0.0.0/17"), (100, False, "0.0.0.0/0")) == [("latent-open", "low")]
    assert found("0.0.0.0/0", (10, True, "41.0.0.0/16"), (100, False, "0.0.0.0/0")) == [("exposed", "critical")]


def test_the_acl_reason_names_what_it_lets_in_or_every_rule_refusing():
    def why(*entries):
        acl = {"subnet-pub": {"id": "acl-1", "entries": [
            {"n": n, "proto": "-1", "allow": allow, "cidr": c, "from": 0, "to": 65535} for n, allow, c in entries]}}
        snap = doc({}, {}, nacls=acl)["regions"]["eu-west-1"]["snapshot"]
        return internet_path(snap, eni([], public="198.51.100.9"), rule(cidrs=["0.0.0.0/0"]))
    assert why((5, False, "0.0.0.0/1"), (6, False, "128.0.0.0/1")) == (
        False, "network ACL acl-1 rules 5, 6 refuse the internet")
    assert why((10, True, "203.0.113.7/32"), (100, False, "0.0.0.0/0")) == (
        False, "network ACL acl-1 lets in only 1 public IP address(es) of 0.0.0.0/0")


def test_the_acl_is_worked_out_once_for_every_interface_behind_it(monkeypatch):
    calls = []
    real = sg_review._acl_opening
    monkeypatch.setattr(sg_review, "_acl_opening", lambda *a: calls.append(a) or real(*a))
    acl = {"subnet-pub": {"id": "acl-1", "entries": [
        {"n": 100, "proto": "-1", "allow": True, "cidr": "0.0.0.0/0", "from": 0, "to": 65535}]}}
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}}
    enis = {f"eni-{i}": eni(["sg-1"], public=f"198.51.100.{i}") for i in range(3)}
    assert keys(posture_findings(doc(g, enis, nacls=acl))) == [("exposed", "critical")]
    assert len(calls) == 1


def test_the_internet_sources_counted_are_the_ones_in_the_rules_range():
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["41.0.0.0/8"])]}}
    d = doc(g, {"eni-1": eni(["sg-1"], public="198.51.100.9")})
    d["chunks"] = [{"r": "eu-west-1", "s": 0, "e": 3600, "st": "ok"}]
    (it,) = posture_findings(d, {("eni-1", "6", 22): {"1.2.3.4"}})
    assert "No internet source connected" in it["reason"], "1.2.3.4 came in by another rule"
    (it,) = posture_findings(d, {("eni-1", "6", 22): {"1.2.3.4", "41.1.1.1", "not-an-address"}})
    assert "1 internet source(s) connected" in it["reason"]


def test_the_acl_answer_is_not_carried_into_another_region():
    shut = {"id": "acl-1", "entries": [{"n": 1, "proto": "-1", "allow": False, "cidr": "0.0.0.0/0", "from": 0, "to": 65535}]}
    wide = {"id": "acl-1", "entries": [{"n": 1, "proto": "-1", "allow": True, "cidr": "0.0.0.0/0", "from": 0, "to": 65535}]}
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}}
    a = doc(g, {"eni-1": eni(["sg-1"], public="198.51.100.9")}, nacls={"subnet-pub": shut})
    b = doc(g, {"eni-2": eni(["sg-1"], public="198.51.100.10")}, nacls={"subnet-pub": wide})
    a["regions"]["eu-west-2"] = b["regions"]["eu-west-1"]  # read after eu-west-1, the same ACL id
    got = sorted((it["region"], it["key"]) for it in posture_findings(a))
    assert got == [("eu-west-1", "latent-open"), ("eu-west-2", "exposed")]
    (latent,) = [it for it in posture_findings(a) if it["key"] == "latent-open"]
    assert "Widening the network ACL exposes it" in latent["reason"]


def test_a_latent_rule_names_the_interface_one_acl_edit_away():
    shut = {"subnet-pub": {"id": "acl-1", "entries": [
        {"n": 1, "proto": "-1", "allow": False, "cidr": "0.0.0.0/0", "from": 0, "to": 65535}]}}
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}}
    enis = {"eni-1": eni(["sg-1"]), "eni-2": eni(["sg-1"], public="198.51.100.9")}  # eni-1: no public address
    (it,) = posture_findings(doc(g, enis, nacls=shut))
    assert it["key"] == "latent-open" and "network ACL acl-1" in it["reason"]
    assert "Widening the network ACL exposes it" in it["reason"]


def test_two_acls_without_an_id_are_not_taken_for_one():
    acl = lambda allow: {"id": "", "entries": [{"n": 1, "proto": "-1", "allow": allow, "cidr": "0.0.0.0/0",
                                                "from": 0, "to": 65535}]}
    routes = {"read": True, "main": {}, "subnets": {s: {"igw4": True, "igw6": True, "table": "rtb-1"}
                                                    for s in ("subnet-a", "subnet-b")}}
    g = {"sg-1": {"name": "admin", "rules": [rule(cidrs=["0.0.0.0/0"])]}}
    enis = {"eni-1": eni(["sg-1"], subnet="subnet-a", public="198.51.100.9"),
            "eni-2": eni(["sg-1"], subnet="subnet-b", public="198.51.100.10")}
    (it,) = posture_findings(doc(g, enis, routes=routes, nacls={"subnet-a": acl(False), "subnet-b": acl(True)}))
    assert it["key"] == "exposed" and it["interfaces"] == ["eni-2"]
