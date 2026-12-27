"""A rule as AWS returns it, saved by the review and by the database, is one rule all the way: the verdict names the
rule the group holds, so what Tighten, Remediate and the review page's plan ask to remove is there to be removed."""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess
import time

import pytest

import sg_assets
import sg_console
import sg_db
import sg_ipintel as ipintel
import sg_remediate as rem
import sg_review
import sg_review_demo as demo

ACCOUNT, REGION, GID, ENI = demo.ACCOUNT, demo.REGION, "sg-0spell00000000001", "eni-0spell"
ACTOR = f"arn:aws:sts::{ACCOUNT}:assumed-role/Admin/alice"
NOW = int(time.time())


def _perm(proto, lo=None, hi=None, v6=False):
    ports = {} if lo is None else {"FromPort": lo, "ToPort": hi}
    return {"IpProtocol": proto, **ports, **({"Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}]} if v6 else {"IpRanges": [{"CidrIp": "10.0.0.0/8"}]})}


PERMS = {"tcp 443": _perm("tcp", 443, 443), "udp 53": _perm("udp", 53, 53), "all traffic": _perm("-1"), "esp": _perm("50"),
         "ping": _perm("icmp", 8, -1), "every icmp": _perm("icmp", -1, -1), "echo reply": _perm("icmp", 0, -1),
         "fragmentation needed": _perm("icmp", 3, 4), "ping, IPv6": _perm("icmpv6", 128, -1, v6=True),
         "every icmpv6": _perm("icmpv6", -1, -1, v6=True)}  # fmt: skip
each = pytest.mark.parametrize("perm", PERMS.values(), ids=PERMS)
FLOW = {"tcp": ("6", 443), "udp": ("17", 53), "icmp": ("1", 0), "icmpv6": ("58", 0), "50": ("50", 0), "-1": ("50", 0)}


@pytest.fixture
def account(tmp_path):
    """account(perm, ...): a console on an account with one group holding these rules, each used by one client."""
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path / "data")

    def make(*perms, saved=sg_review._rule):
        doc = demo.build_doc(ACCOUNT, NOW, 1)  # its snapshot: the rules and flows below replace the rest
        snap = doc["regions"][REGION]["snapshot"]
        snap["groups"] = {GID: {"name": "spell", "vpc": "vpc-0demo", "tag": "", "owner": ACCOUNT, "egress": [],
                                "rules": [saved(p) for p in perms]}}
        snap["enis"] = {ENI: {**snap["enis"]["eni-0app1"], "ips": ["10.20.9.9"], "ipv6": ["2a05:d018:abc:c00::9"], "groups": [GID]}}
        rows = [row for p in perms for proto, port in [FLOW[p["IpProtocol"]]] for row in (
            ["10.1.0.7", "10.20.9.9", ENI, proto, port, "ACCEPT", 5],
            ["2001:db8:1::7", "2a05:d018:abc:c00::9", ENI, proto, port, "ACCEPT", 5])]  # fmt: skip
        doc["chunks"] = [{"r": REGION, "s": NOW - d * 86400, "e": NOW - (d - 1) * 86400, "st": "ok", "b": 0, "rows": rows, "pub": []}
                         for d in range(40, 0, -1)]  # fmt: skip
        sg_review.save(doc)
        st = sg_db.Store(tmp_path / "sg.db")
        with st:
            rules = sg_db.rules_from_permissions(perms, sg_db.IN)
            st.import_region(ACCOUNT, REGION, {GID: {"name": "spell", "vpc": "vpc-0demo", "description": "", "rules": rules}}, ACTOR)
            sg_assets.observe_assets(st, ACCOUNT, REGION, [
                {"eni": ENI, "instance": "i-1", "asg": "", "kind": "interface", "vpc_id": "vpc-0demo", "ips": ["10.20.9.9"],
                 "groups": [GID], "description": ""}], ACTOR)  # fmt: skip
        st.close()
        targets = type("NoAws", (), {"actor": ACTOR})()
        return sg_console.Console(str(tmp_path / "sg.db"), targets=targets)

    yield make
    ipintel.set_data_dir(old)


def _old(perm):
    """A rule as sg_review saved it before 5.69.0: without the ICMP type and code."""
    return {k: v for k, v in sg_review._rule(perm).items() if k != "icmp"}


def _held(perm):
    (rule,) = sg_db.rules_from_permissions([perm], sg_db.IN)
    return rule


def _asked(con):
    st = con.store()
    try:
        return [(c["op"], sg_db._rule_tuple(c["rule"])) for r in st.requests() for c in r["changes"]]
    finally:
        st.close()


def _page(name):
    return (pathlib.Path(sg_console.__file__).parent / "assets" / name).read_text(encoding="utf-8")


def _js(code):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    return json.loads(subprocess.run([node, "-e", code], capture_output=True, text=True, check=True, encoding="utf-8").stdout)


def _is_narrowed(asked, held):
    assert ("remove", held) in asked, "the rule the group holds goes"
    adds = [r for op, r in asked if op == "add"]
    assert adds and all(r[:4] == held[:4] and r[4] != held[4] for r in adds), "and comes back for fewer sources, otherwise the same"


@each
def test_remediate_asks_to_remove_the_rule_the_group_holds(account, perm):
    con = account(perm)
    con.remediate({"account": ACCOUNT, "days": 40, "groups": [GID]})
    _is_narrowed(_asked(con), _held(perm))


@each
def test_tighten_asks_to_remove_the_rule_the_group_holds(account, perm):
    con = account(perm)
    con.tighten({"account": ACCOUNT, "region": REGION})
    _is_narrowed(_asked(con), _held(perm))


@each
def test_remediate_counts_the_rules_left_without_the_one_it_replaces(account, perm):
    con = account(perm)
    (group,) = con.remediation(ACCOUNT, 40)["groups"]
    left = rem.after(group, con._account_groups(ACCOUNT)[0])
    assert left and _held(perm) not in left


@each
def test_the_group_view_finds_the_verdict_of_a_rule_the_database_holds(account, perm):
    con = account(perm)
    (group,), (verdict,) = con.groups(ACCOUNT, REGION), con.verdicts(ACCOUNT, REGION)["rules"]
    assert [r["key"] for r in group["rules"]] == [verdict["key"]]
    assert "plan.get(r.key)" in _page("sg_console.html")


@pytest.mark.parametrize("saved", [sg_review._rule, _old], ids=["this version", "before 5.69.0"])
@each
def test_the_apply_preview_says_who_used_the_rule_it_removes(account, perm, saved):
    con = account(perm, saved=saved)
    st = con.store()
    with st:
        st.set_approvals(False, ACTOR, "one person in this test")
        st.propose(ACCOUNT, REGION, ACTOR, "remove it", "", [(GID, "remove", _held(perm), "")])
    st.close()
    (change,) = con.apply_preview({"account": ACCOUNT, "region": REGION})["changes"]
    assert change["evidence"]["lost"] and change["flows"]


@pytest.mark.parametrize("perm", [*PERMS.values(), _perm("tcp", 400, 500)], ids=[*PERMS, "a range used on one port"])
def test_the_new_ranges_table_says_the_ports_of_the_new_rule(account, perm):
    con = account(perm)
    rules = con.verdicts(ACCOUNT, REGION)["rules"]
    assert perm.get("ToPort") != 500 or {(n["from"], n["to"]) for r in rules for n in r["new"]} == {(443, 443)}
    got = con.group_detail({"account": ACCOUNT, "region": REGION, "group": GID, "rules": rules})["rules"]
    assert [[(x["from"], x["to"]) for x in r["ranges"]] for r in got] == [[(n["from"], n["to"]) for n in r["new"]] for r in rules]
    row = next(line for line in _page("sg_console.html").splitlines() if 'paged("ranges", rng' in line)
    assert "portTxt(x.proto, x.from, x.to)" in row


def test_rules_that_differ_in_protocol_or_icmp_type_alone_are_chosen_one_at_a_time(account):
    perms = [_perm("tcp", 53, 53), _perm("udp", 53, 53), PERMS["echo reply"], PERMS["every icmp"]]
    con = account(*perms)
    verdicts = {(v["proto"], v["from"], v["to"]): v["key"] for v in con.verdicts(ACCOUNT, REGION)["rules"]}
    assert len(set(verdicts.values())) == 4
    con.tighten({"account": ACCOUNT, "region": REGION, "keys": [verdicts["1", 0, -1]]})
    assert _asked(con) == [("remove", _held(PERMS["echo reply"])), ("add", ("in", "icmp", 0, -1, "10.1.0.7/32"))]


@pytest.mark.parametrize("perm", [PERMS["every icmp"], PERMS["echo reply"], PERMS["every icmpv6"]], ids=["icmp", "reply", "icmpv6"])
def test_a_read_from_before_the_icmp_type_was_kept_is_not_guessed_at(account, perm):
    con = account(perm, saved=_old)
    (verdict,) = con.verdicts(ACCOUNT, REGION)["rules"]
    assert verdict["action"] == "wait" and verdict["new"] is None and "Read the account again" in verdict["note"]


@pytest.mark.parametrize("perm", [p for p in PERMS.values() if "IpRanges" in p], ids=[k for k, p in PERMS.items() if "IpRanges" in p])
def test_the_review_pages_plan_file_names_the_rule_the_group_holds(account, perm):
    account(perm)
    (row,) = sg_review.page_data(sg_review.load(ACCOUNT), names=[])["fit"]["rules"]
    perm_of = re.search(r"^  const permOf = .*$", _page("sg_review.html"), re.M)[0]
    sent = _js(f"{perm_of}; const r = {json.dumps(row)}; console.log(JSON.stringify(permOf(r, [r.source], r.desc)))")
    plan = {"schema": "sg-tightener.plan/v1", "groups": [{"group_id": GID, "revoke": [sent]}]}
    assert [(op, r) for _g, op, r, _d in sg_db.plan_changes(plan, ACCOUNT)] == [("remove", _held(perm))]


def test_the_plan_file_of_a_read_from_before_the_icmp_type_was_kept_does_not_guess_either(account):
    """Type 8 of any code was saved as 8 to 65535, which says enough; type 0 and every type were saved alike."""
    account(PERMS["ping"], PERMS["every icmp"], PERMS["echo reply"], saved=_old)
    assert [r["icmp"] for r in sg_review.page_data(sg_review.load(ACCOUNT), names=[])["fit"]["rules"]] == [(8, -1)]


def test_a_ping_rule_of_a_read_from_before_the_icmp_type_was_kept_is_narrowed(account):
    con = account(PERMS["ping"], saved=_old)
    con.tighten({"account": ACCOUNT, "region": REGION})
    _is_narrowed(_asked(con), _held(PERMS["ping"]))


def _port_txt():
    return "".join(re.search(rf"^  const {name} = .*$", _page("sg_console.html"), re.M)[0] for name in ("PN", "portTxt"))


def test_the_console_page_says_an_icmp_rules_type_and_code():
    rules = [["1", 8, -1], ["icmp", 3, 4], ["58", -1, -1], ["1", 0, -1], ["6", 443, 443], ["6", 0, 65535], ["-1", 0, 65535], ["50", -1, -1]]
    said = _js(f"{_port_txt()}; console.log(JSON.stringify({json.dumps(rules)}.map((r) => portTxt(...r))))")
    assert said == ["icmp type 8", "icmp type 3 code 4", "all icmpv6", "icmp type 0", "tcp 443", "tcp all ports", "all traffic", "all 50"]


ANY = "0.0.0.0/0"


@pytest.mark.parametrize("rule, asked, lets_in", [
    (("icmp", 3, 4), ("icmp", 3, -1), False),  # type 3 with any code is more than its code 4
    (("icmp", 3, -1), ("icmp", 3, 4), True),
    (("icmp", 3, -1), ("icmp", 3, -1), True),
    (("icmp", -1, -1), ("icmp", 3, -1), True),
    (("icmp", 0, -1), ("icmp", -1, -1), False),
    (("icmp", 3, 4), ("icmp", 3, 3), False),
    (("icmpv6", 1, 4), ("icmpv6", 1, -1), False),
    (("tcp", 3, 4), ("tcp", 3, 4), True),
    (("tcp", 1, 9), ("tcp", 3, 4), True),
    (("-1", -1, -1), ("icmp", 3, 4), True),
])  # fmt: skip
def test_icmp_type_and_code_are_values_not_a_range(rule, asked, lets_in):
    assert sg_console._covers((sg_db.IN, *rule, ANY), "10.1.0.7", *asked) is lets_in


@pytest.mark.parametrize("proto, name", [("1", "icmp"), ("58", "icmpv6"), ("50", "50")])
def test_letting_in_refused_traffic_that_has_no_port_asks_for_every_type(account, proto, name):
    con = account(PERMS["echo reply"])
    got = con.fix_refused({"account": ACCOUNT, "region": REGION, "eni": ENI, "src": "10.1.0.8", "proto": proto, "port": 0})
    assert (got["rule"]["proto"], got["rule"]["from"], got["rule"]["to"]) == (name, -1, -1)
    assert got["recommend"]["kind"] == "add", "the rule for replies does not let a ping in"


def test_rules_for_ping_replies_are_not_taken_for_ones_that_let_a_refused_ping_in(account):
    held, gone, asked = [("in", "icmp", 0, 0, c) for c in ("10.0.0.0/8", "10.1.0.0/16", "10.1.0.0/24")]  # flow logs give a ping port 0
    con = account(_perm("icmp", 0, 0), {**_perm("icmp", 0, 0), "IpRanges": [{"CidrIp": gone[4]}]})
    st = con.store()
    with st:
        st.observe(ACCOUNT, REGION, {GID: {"name": "spell", "vpc": "vpc-0demo", "description": "", "rules": {held: ""}}}, ACTOR, None)
        st.propose(ACCOUNT, REGION, ACTOR, "more replies", "", [(GID, "add", asked, "")])
    st.close()
    got = con.fix_refused({"account": ACCOUNT, "region": REGION, "eni": ENI, "src": "10.1.0.8", "proto": "1", "port": 0})
    assert [(g["serves_port"], g["lets_in"]) for g in got["groups"]] == [(False, False)]
    assert got["broken_by"] == [] and got["waiting"] == []


@pytest.mark.parametrize("proto, port, what, on", [("1", 0, "all icmp", "icmp"), ("58", 0, "all icmpv6", "icmpv6"), ("6", 8443, "tcp 8443", "tcp 8443")])
@pytest.mark.parametrize("kind", ["add", "own", "keep"])
def test_the_fix_dialog_shows_the_rule_it_proposes(account, kind, proto, port, what, on):
    con = account(_perm("udp", 53, 53))
    if kind != "add":  # on three interfaces, none of them let in on this port: no group to add it to without opening the others
        st = con.store()
        with st:
            sg_assets.observe_assets(st, ACCOUNT, REGION, [
                {"eni": eni, "instance": "i-1", "asg": "", "kind": "interface", "vpc_id": "vpc-0demo", "ips": ["10.20.9.9"],
                 "groups": [GID], "description": ""} for eni in (ENI, "eni-2", "eni-3")], ACTOR)  # fmt: skip
        st.close()
    got = con.fix_refused({"account": ACCOUNT, "region": REGION, "eni": ENI, "src": "10.1.0.8", "proto": proto, "port": port,
                           "scan": kind == "keep"})
    assert got["recommend"]["kind"] == kind
    page = _page("sg_console.html")
    fix = page[page.index("  function fixHtml(r, f) {"):page.index("  // The other interfaces it was refused on, on the same port")]
    row = {"src": "10.1.0.8", "flows": 5, "proto": proto, "port": port, "eni": ENI, "groups": [GID], "verdict": "v", "sev": "info"}
    html = _js(f"""{_port_txt()}; {re.search(r"^  const PROTO = .*$", page, re.M)[0]}
      const LOC = "en", SEV = {{}}, refusedData = null, esc = (x) => String(x ?? ""), when = String;
      const [intro, loading, pills, issueHelp, alsoHtml] = Array(5).fill(() => ""); {fix}
      console.log(JSON.stringify(fixHtml({json.dumps(row)}, {json.dumps(got)})))""")
    box = html[html.index('<div class="rec '):]
    assert f"inbound <code>{what} from 10.1.0.8/32</code>" in box and f"Lets in on {what}</th>" in box
    if kind == "own":
        assert f"none lets anything in on {what}: adding it to one would open {what} on all of them" in box
    if kind != "keep":
        assert f"Refused 5 flows from 10.1.0.8 on {on} (v)." in box


def test_the_fix_dialog_says_every_icmp_type_where_a_group_lets_others_in(account):
    con = account(PERMS["every icmp"], _perm("tcp", 443, 443))
    for proto, port, what in (("1", 0, "all icmp"), ("6", 443, "tcp 443")):
        got = con.fix_refused({"account": ACCOUNT, "region": REGION, "eni": ENI, "src": "192.0.2.8", "proto": proto, "port": port})
        assert f"already lets others in on {what} to this interface" in got["recommend"]["why"] and got["what"] == what
    assert "already serves ${esc(f.what)}" in _page("sg_console.html")


@pytest.mark.parametrize("ask", ["tighten", "remediate"])
def test_a_rule_the_group_no_longer_wants_is_not_let_back_in_narrower(account, ask):
    con = account(PERMS["tcp 443"], PERMS["ping"])
    st = con.store()
    with st:
        st.set_approvals(False, ACTOR, "one person in this test")
        st.propose(ACCOUNT, REGION, ACTOR, "retired", "", [(GID, "remove", _held(PERMS["tcp 443"]), "")])  # after the read
        st.set_approvals(True, ACTOR, "and on again")
    st.close()
    before = len(_asked(con))
    got = con.tighten({"account": ACCOUNT, "region": REGION}) if ask == "tighten" else \
        con.remediate({"account": ACCOUNT, "days": 40, "groups": [GID]})["requests"][0]
    assert got["left_out"].startswith("1 new rule(s) left out: what they would replace"), "said on the page"
    new = _asked(con)[:-before]  # newest request first
    assert sorted(new) == [("add", ("in", "icmp", 8, -1, "10.1.0.7/32")), ("remove", _held(PERMS["ping"]))]
