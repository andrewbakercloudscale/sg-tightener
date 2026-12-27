"""sg_remediate: an account's plan from its flow logs, the merges, the requests it proposes and applying a merge."""

from __future__ import annotations

import copy
import time

import pytest

import sg_assets
import sg_console
import sg_db
import sg_ipintel as ipintel
import sg_remediate as rem
import sg_review
import sg_tightener
import sg_review_demo as demo

ACCOUNT = "123456789012"
ACTOR = "arn:aws:sts::123456789012:assumed-role/Admin/alice"
TWIN = "sg-0appb000000000013"


def _store_groups(doc: dict, store: sg_db.Store) -> None:
    with store:
        for region, x in doc["regions"].items():
            groups = {}
            for gid, g in x["snapshot"]["groups"].items():
                rules = {}
                for direction, rs in (("in", g["rules"]), ("out", g.get("egress") or [])):
                    for r in rs:
                        p = sg_db._proto(r["proto"])
                        f, t = (-1, -1) if p == "-1" else (r["from"], r["to"])
                        for c in list(r.get("cidrs") or []) + list(r.get("cidrs6") or []):
                            rules[(direction, p, f, t, c)] = ""
                groups[gid] = {"name": g["name"], "vpc": g["vpc"], "description": "", "rules": rules}
            store.import_region(ACCOUNT, region, groups, ACTOR)
            assets = [{"eni": e, "instance": "i-0" + e[-6:], "asg": "", "kind": "interface", "vpc_id": "vpc-0demo",
                       "ips": v.get("ips") or [], "groups": sorted(v.get("groups") or []), "description": ""}
                      for e, v in x["snapshot"]["enis"].items()]  # fmt: skip
            sg_assets.observe_assets(store, ACCOUNT, region, assets, ACTOR)


@pytest.fixture
def world(tmp_path):
    """The demo account, with a twin of app-servers on one of its interfaces: the two should merge."""
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path / "data")
    doc = demo.build_doc(ACCOUNT, time.time(), 90)
    for x in doc["regions"].values():
        g = x["snapshot"]["groups"]
        g[TWIN] = {**copy.deepcopy(g["sg-0app0000000000001"]), "name": "app-servers-blue"}
        x["snapshot"]["enis"]["eni-0app2"]["groups"] = [TWIN]
    sg_review.save(doc)
    st = sg_db.Store(tmp_path / "sg.db")
    _store_groups(doc, st)
    st.close()

    class T:
        actor = ACTOR

        def session(self, a):
            raise AssertionError("these tests do not reach AWS")

    c = sg_console.Console(str(tmp_path / "sg.db"), targets=T())
    yield {"console": c, "doc": doc, "db": tmp_path / "sg.db"}
    ipintel.set_data_dir(old)


def test_flow_status_and_window(world):
    doc = world["doc"]
    assert rem.flow_status(doc) == "read"
    assert rem.flow_status({"chunks": []}) in ("not-read", "unknown", "no-flow-logs")
    _, days = rem.window(doc, 30)
    assert 29 <= days <= 31
    _, all_days = rem.window(doc, 365)
    assert all_days > days


def test_the_plan_narrows_every_group_and_counts_before_and_after(world):
    p = world["console"].remediation(ACCOUNT, 90)
    assert p["status"] == "read" and p["account"] == ACCOUNT
    T = p["totals"]
    assert T["groups"] == len(p["groups"]) and T["new_addresses"] < T["addresses"]
    assert T["narrowed"] > 0 and T["removed"] > 0
    assert set(T["mix"]) <= set(sg_review.CATS) and sum(T["mix"].values()) > 0
    db = next(g for g in p["groups"] if g["name"] == "payments-db")
    assert db["new_addresses"] < db["addresses"] and "internal" in db["mix"]
    # rules open to everyone are left for a person, and not counted in the IPv4 totals
    assert T["open"] >= 1


def test_twins_merge_but_never_onto_a_public_source(world):
    p = world["console"].remediation(ACCOUNT, 90)
    merges = p["merges"]
    assert len(merges) == 1
    m = merges[0]
    assert {x["name"] for x in m["members"]} == {"app-servers", "app-servers-blue"}
    assert m["target_name"] == "app-servers"  # the one with the most interfaces
    for x in m["members"]:
        assert x["gain_addresses"] <= rem.MERGE_EXTRA_ADDRESSES and not x["gain_ports"]
        assert not any(sg_review.open_source(r["source"]) for r in x["extra"])


def test_fits_rules():
    own = {("in", "tcp", 443, 443, "10.0.0.1/32")}
    assert rem._fits(own, own | {("in", "tcp", 443, 443, "10.0.0.2/32")})  # a private address on a port it has
    assert not rem._fits(own, own | {("in", "tcp", 443, 443, "52.95.3.5/32")})  # never a public one
    assert not rem._fits(own, own | {("in", "tcp", 443, 443, "203.0.113.10/31")})  # documentation ranges are public too
    assert not rem._fits(own, own | {("in", "tcp", 443, 443, "0.0.0.0/0")})
    assert not rem._fits(own, own | {("in", "tcp", 443, 443, "10.1.0.0/16")})  # too many more addresses
    assert rem._fits(own, own | {("in", "tcp", 8443, 8443, "10.0.0.1/32")})  # one more port, same source
    assert not rem._fits(own, own | {("in", "tcp", 3389, 3389, "10.0.0.1/32")})  # never a risky port
    assert not rem._fits(own, own | {("in", "tcp", 8443, 8443, "10.0.0.1/32"), ("in", "tcp", 9443, 9443, "10.0.0.1/32")})


def test_unticking_a_member_drops_its_merge(world):
    p = world["console"].remediation(ACCOUNT, 90)
    groups, _ = world["console"]._account_groups(ACCOUNT)
    keep = {g["id"] for g in p["groups"]} - {TWIN}
    assert rem.find_merges(p["groups"], groups, keep) == []


def _applied(st, region):
    """Every approved rule request of the region carried out: AWS holds what is wanted."""
    for gid, g in st.groups(ACCOUNT, region).items():
        st.synced(ACCOUNT, region, gid, {**g, "rules": st.rules(ACCOUNT, region, gid, "desired")}, ACTOR, "tool", "applied")
    st.settle(ACCOUNT, region)


@pytest.mark.parametrize("name, action, applied", [
    ("app-servers-blue", "tighten", False), ("app-servers-blue", "tighten", True), ("payments-db", "tighten", True),
    ("app-servers-blue", "keep", False), ("app-servers", "keep", False), ("app-servers-blue", "outbound", False)])  # fmt: skip
def test_a_merge_does_not_let_back_in_what_was_taken_out_since(world, name, action, applied):
    """The member's rule went after the read, but the merge gave its interfaces the target's copy of what replaces it.
    A group that is not merged does not hold the merge back."""
    c = world["console"]
    p = c.remediation(ACCOUNT, 90)
    g = next(g for g in p["groups"] if g["name"] == name)
    if action == "outbound":
        gone = next(iter(c._account_groups(ACCOUNT)[0][g["region"]][g["id"]]["out"]))
    else:
        r = next(r for r in g["rules"] if r["action"] == action)
        gone = rem._tup("in", r["proto"], r["from"], r["to"], r["source"])
    st = sg_db.Store(world["db"])
    try:
        with st:
            st.set_approvals(False, ACTOR, "one person in this test")
            st.propose(ACCOUNT, g["region"], ACTOR, "retired", "", [(g["id"], "remove", gone, "")])
            if applied:
                _applied(st, g["region"])
            st.set_approvals(True, ACTOR, "and on again")
        ask = {"account": ACCOUNT, "days": 90, "groups": [g["id"] for g in p["groups"]], "merges": [m["id"] for m in p["merges"]]}
        if name == "payments-db":
            assert [r["kind"] for r in c.remediate(ask)["requests"]] == ["rules", "merge"]
            return
        n = len(st.requests())
        with pytest.raises(sg_console.ConsoleError, match=f"untick the merge of .* what {name} no longer wants: (inbound tcp|outbound)"):
            c.remediate(ask)
        assert len(st.requests()) == n, "nothing half asked for"
        assert [r["kind"] for r in c.remediate({**ask, "merges": []})["requests"]] == ["rules"]
    finally:
        st.close()


def test_a_merge_can_follow_once_the_narrower_rules_are_applied(world):
    """The same plan again: its old rules are gone because it was carried out. The target still gets the other
    member's clients, though they are inside the rule it gave up: they are not what replaces that one."""
    c = world["console"]
    p = c.remediation(ACCOUNT, 90)
    ask = {"account": ACCOUNT, "days": 90, "groups": [g["id"] for g in p["groups"]]}
    (made,) = c.remediate({**ask, "merges": []})["requests"]
    st = sg_db.Store(world["db"])
    try:
        with st:
            st.set_approvals(False, ACTOR, "one person in this test")
            st.decide(made["id"], ACTOR, True)
            _applied(st, made["region"])
            st.set_approvals(True, ACTOR, "and on again")
        rules, merge = [st._request(r["id"]) for r in c.remediate({**ask, "merges": [m["id"] for m in p["merges"]]})["requests"]]
        target = merge["changes"]["target"]
        have, need = set(st.rules(ACCOUNT, merge["region"], target, "synced")), {sg_db._rule_tuple(x) for x in merge["changes"]["need"]}
        assert {(x["group"], x["op"]) for x in rules["changes"]} == {(target, "add")}
        assert {sg_db._rule_tuple(x["rule"]) for x in rules["changes"]} == need - have != set()
    finally:
        st.close()


def test_a_region_with_nothing_left_to_change_does_not_stop_the_others(world):
    """Its rules were taken out since the read: the other region's request is made, and both are said."""
    c = world["console"]
    p = c.remediation(ACCOUNT, 90)
    st = sg_db.Store(world["db"])
    try:
        first = p["groups"][0]["region"]
        g = next(g for g in p["groups"] if g["region"] == first and any(r["action"] == "tighten" for r in g["rules"]))
        other = {**copy.deepcopy(g), "region": "eu-north-1"}  # before eu-west-1: asked for first
        with st:
            st.import_region(ACCOUNT, "eu-north-1", {g["id"]: {"name": "x", "vpc": "vpc-9", "description": "", "rules": {}}}, ACTOR)
        groups, assets = c._account_groups(ACCOUNT)
        with pytest.raises(rem.RemediateError, match=r"eu-north-1: .* taken out .* Proposed all the same: #\d+$"):
            rem.propose(st, ACCOUNT, {**p, "groups": [other, g]}, groups, assets, [g["id"]], [], ACTOR)
        assert [(r["region"], r["kind"]) for r in st.requests()] == [(first, "rules")]
    finally:
        st.close()


def test_propose_makes_a_rules_request_and_a_merge_request(world):
    c = world["console"]
    p = c.remediation(ACCOUNT, 90)
    res = c.remediate({"account": ACCOUNT, "days": 90, "groups": [g["id"] for g in p["groups"]],
                       "merges": [m["id"] for m in p["merges"]]})
    kinds = sorted(r["kind"] for r in res["requests"])
    assert kinds == ["merge", "rules"]
    st = sg_db.Store(world["db"])
    try:
        merge = next(r for r in st.requests() if r["kind"] == "merge")
        assert merge["status"] == "pending" and merge["changes"]["target"] == "sg-0app0000000000001"
        assert "eni-0app2" in merge["changes"]["enis"]
        # the rule request gives the target every rule the merged groups need
        rules = next(r for r in st.requests() if r["kind"] == "rules")
        added = {sg_db._rule_tuple(x["rule"]) for x in rules["changes"] if x["op"] == "add" and x["group"] == merge["changes"]["target"]}
        removed = {sg_db._rule_tuple(x["rule"]) for x in rules["changes"] if x["op"] == "remove" and x["group"] == merge["changes"]["target"]}
        assert ("in", "tcp", 443, 443, "10.0.0.0/8") in removed, "the target's own rule is narrowed all the same"
        kept = set(st.rules(ACCOUNT, merge["region"], merge["changes"]["target"], "synced")) - removed
        assert {sg_db._rule_tuple(x) for x in merge["changes"]["need"]} <= added | kept
    finally:
        st.close()


@pytest.mark.parametrize("held, said", [(10.0, "10"), (0.0, "8"), (None, "8")], ids=["10 of 90", "a flow log made again a moment ago", "not known"])
def test_a_request_says_the_days_its_rules_rest_on(held, said, world, monkeypatch):
    """Its region was read for 10 days, another for 90: the request said 90."""
    c, plan = world["console"], rem.plan

    def short(*a, **k):
        p = plan(*a, **k)
        first = next(r for g in p["groups"] for r in g["rules"] if r["action"] in rem.ACTIONABLE)
        first["days"] = held
        if not held:
            for r in (r for g in p["groups"] for r in g["rules"]):
                r["days"] = held
        return p

    monkeypatch.setattr(rem, "plan", short)
    p = c.remediation(ACCOUNT, 90)
    c.remediate({"account": ACCOUNT, "days": 90, "groups": [g["id"] for g in p["groups"]], "merges": []})
    st = sg_db.Store(world["db"])
    try:
        (r,) = st.requests()
        assert f"what {said}" in r["reason"] and "days of VPC flow logs show" in r["reason"] and p["have_days"] > 80
    finally:
        st.close()


def test_nothing_chosen_is_refused(world):
    c = world["console"]
    with pytest.raises(sg_console.ConsoleError):
        c.remediate({"account": ACCOUNT, "days": 90, "groups": [], "merges": []})


class FakeEC2:
    def __init__(self):
        self.calls = []

    def modify_network_interface_attribute(self, **kw):
        self.calls.append(kw)


def _name(st, account, region, state, source):
    """A rule of some other group that names ``source``."""
    st.db.execute("INSERT INTO rules (account, region, group_id, state, direction, proto, from_port, to_port, source) "
                  "VALUES (?, ?, 'sg-0db00000000000099', ?, 'in', 'tcp', 5432, 5432, ?)", (account, region, state, source))


def _approved_merge(world):
    c = world["console"]
    p = c.remediation(ACCOUNT, 90)
    c.remediate({"account": ACCOUNT, "days": 90, "groups": [g["id"] for g in p["groups"]],
                 "merges": [m["id"] for m in p["merges"]]})
    st = sg_db.Store(world["db"])
    rid = next(r["id"] for r in st.requests() if r["kind"] == "merge")
    with st:
        st.db.execute("UPDATE requests SET status = 'approved', decided_by = 'the approver', decided_at = '2020-01-01T00:00:00Z', "
                      "note = 'looks fine.' WHERE id = ?", (rid,))
    return st, rid


def test_a_merge_waits_for_enforce_and_for_the_rules(world, monkeypatch):
    st, rid = _approved_merge(world)
    try:
        monkeypatch.setattr(sg_db, "ensure_current", lambda *a, **k: [])
        with pytest.raises(sg_db.Refused):
            rem.apply_merge(st, FakeEC2(), ACCOUNT, rid, ACTOR)  # surveillance mode
        with st:
            st.set_mode(ACCOUNT, sg_db.ENFORCE, ACTOR, "test")
        with pytest.raises(rem.RemediateError, match="apply the rule changes"):
            rem.apply_merge(st, FakeEC2(), ACCOUNT, rid, ACTOR)
    finally:
        st.close()


def test_a_merge_moves_the_interfaces_and_can_be_undone(world, monkeypatch):
    st, rid = _approved_merge(world)
    try:
        r = st._request(rid)
        with st:
            st.set_mode(ACCOUNT, sg_db.ENFORCE, ACTOR, "test")
            # rules naming another group, or this merge's target in another region, do not stand in its way
            _name(st, ACCOUNT, r["region"], "synced", "sg-0other00000000001")
            _name(st, ACCOUNT, "ap-made-up-1", "synced", r["changes"]["target"])
        m = st._request(rid)["changes"]
        monkeypatch.setattr(sg_db, "ensure_current", lambda *a, **k: [])
        monkeypatch.setattr(st, "rules", lambda *a, **k: {sg_db._rule_tuple(x): "" for x in m["need"]})
        live = [{"eni": e, "instance": "", "asg": "", "kind": "interface", "vpc_id": "vpc-0demo", "ips": [],
                 "groups": g, "description": ""} for e, g in m["enis"].items()]  # fmt: skip
        monkeypatch.setattr(sg_assets, "describe_assets", lambda ec2: live)
        ec2 = FakeEC2()
        out = rem.apply_merge(st, ec2, ACCOUNT, rid, ACTOR)
        assert out["moved"] == 1 and not out["skipped"]
        assert ec2.calls == [{"NetworkInterfaceId": "eni-0app2", "Groups": [m["target"]]}]
        assert st._request(rid)["status"] == "applied"
        events = [r[0] for r in st.db.execute("SELECT action FROM audit")]
        assert "asset-swapped" in events and "groups-merged" in events
    finally:
        st.close()


_WEB = ("in", "tcp", 443, 443, "10.0.0.0/24")
_ANY_OUT = ("out", "-1", -1, -1, "0.0.0.0/0")


def _twins(a_extra=(), b_extra=(), db_rules=()):
    """sg-a (the target, on more interfaces) and sg-b let in the same traffic; sg-db is on an interface that cannot
    move, so it is never a member itself."""
    def g(*rules):
        return {"in": {t: "" for t in rules if t[0] == "in"}, "out": {t: "" for t in (_ANY_OUT, *rules) if t[0] == "out"}}

    groups = {"eu-west-1": {"sg-a": g(_WEB, *a_extra), "sg-b": g(_WEB, *b_extra), "sg-db": g(*db_rules)}}
    plan = [{"id": gid, "region": "eu-west-1", "vpc": "vpc-1", "name": gid, "enis": n, "movable": mv, "rules": []}
            for gid, n, mv in (("sg-a", 3, True), ("sg-b", 2, True), ("sg-db", 1, False))]  # fmt: skip
    return plan, groups


def test_twins_with_no_rule_naming_them_merge():
    assert [m["id"] for m in rem.find_merges(*_twins(db_rules=[("in", "tcp", 5432, 5432, "10.0.0.0/24")]))] == ["sg-a+sg-b"]


@pytest.mark.parametrize("named", [
    {"db_rules": [("in", "tcp", 5432, 5432, "sg-a")]},  # the target: sg-b's servers would reach the database
    {"db_rules": [("in", "tcp", 5432, 5432, "sg-b")]},  # a member: its servers would lose the database
    {"db_rules": [("out", "tcp", 5432, 5432, "sg-a")]},  # as a destination
    {"db_rules": [("in", "tcp", 5432, 5432, "111122223333/sg-a")]},  # the way another account's group is written
    {"a_extra": [("in", "tcp", 22, 22, "sg-a")], "b_extra": [("in", "tcp", 22, 22, "sg-a")]},  # by the twins themselves
    {"a_extra": [("out", "tcp", 22, 22, "sg-b")], "b_extra": [("out", "tcp", 22, 22, "sg-b")]},
], ids=["target", "member", "destination", "other-account-form", "twins-name-target", "twins-name-member-out"])  # fmt: skip
def test_a_group_a_rule_names_is_never_merged(named):
    assert rem.find_merges(*_twins(**named)) == []


def test_a_group_a_rule_names_is_left_out_and_the_rest_still_merge():
    plan, groups = _twins(db_rules=[("in", "tcp", 5432, 5432, "sg-b")])
    groups["eu-west-1"]["sg-c"] = copy.deepcopy(groups["eu-west-1"]["sg-a"])
    plan.append({**plan[0], "id": "sg-c", "name": "sg-c", "enis": 1})
    assert [m["id"] for m in rem.find_merges(plan, groups)] == ["sg-a+sg-c"]


@pytest.mark.parametrize("who, account, state, form", [
    ("target", ACCOUNT, "synced", "{}"),
    ("member", "999988887777", "synced", ACCOUNT + "/{}"),  # another account's group names it
    ("target", ACCOUNT, "desired", "{}"),  # approved, not applied yet
], ids=["target-same-account", "member-from-another-account", "target-by-a-rule-not-applied-yet"])  # fmt: skip
def test_a_merge_is_cancelled_when_a_rule_names_one_of_its_groups_by_the_time_it_is_applied(world, monkeypatch, who, account, state, form):
    st, rid = _approved_merge(world)
    try:
        r = st._request(rid)
        m = r["changes"]
        gid = m["target"] if who == "target" else m["members"][0]
        with st:
            st.set_mode(ACCOUNT, sg_db.ENFORCE, ACTOR, "test")
            _name(st, account, r["region"], state, form.format(gid))
        monkeypatch.setattr(sg_db, "ensure_current", lambda *a, **k: [])
        monkeypatch.setattr(st, "rules", lambda *a, **k: {sg_db._rule_tuple(x): "" for x in m["need"]})
        monkeypatch.setattr(sg_assets, "describe_assets", lambda ec2: pytest.fail("a refused merge reads no interfaces"))
        ec2 = FakeEC2()
        with pytest.raises(rem.RemediateError, match=f"{gid} is named as the source or destination"):
            rem.apply_merge(st, ec2, ACCOUNT, rid, ACTOR)
        assert ec2.calls == []
        after = st._request(rid)
        assert after["status"] == "cancelled" and gid in after["note"]  # closed: it could never be applied
        assert after["decided_by"] == ACTOR and after["decided_at"] > "2026"  # by whoever went to apply it, then
        # what the approver wrote stays, and who that was
        assert after["note"].startswith("looks fine. Approved by the approver. Cancelled when it came to be applied: ")
        with pytest.raises(rem.RemediateError, match=f"request #{rid} is cancelled: looks fine. Approved by"):
            rem.apply_merge(st, ec2, ACCOUNT, rid, ACTOR)  # a second try says why, not "must be approved"
        assert [d for (d,) in st.db.execute("SELECT detail FROM audit WHERE action = 'request-cancelled'") if gid in d]
        with st:
            st.db.execute("UPDATE requests SET status = 'rejected', note = '' WHERE id = ?", (rid,))
        with pytest.raises(rem.RemediateError, match=f"request #{rid} is rejected$"):  # no note: nothing after it
            rem.apply_merge(st, ec2, ACCOUNT, rid, ACTOR)
    finally:
        st.close()


def test_a_merge_another_apply_finished_meanwhile_is_not_cancelled(world, monkeypatch):
    st, rid = _approved_merge(world)
    try:
        r = st._request(rid)
        with st:
            st.set_mode(ACCOUNT, sg_db.ENFORCE, ACTOR, "test")
            _name(st, ACCOUNT, r["region"], "synced", r["changes"]["target"])

        def finished_elsewhere(*a, **k):  # after this apply read the request as approved
            st.db.execute("UPDATE requests SET status = 'applied', note = 'done' WHERE id = ?", (rid,))
            return []

        monkeypatch.setattr(sg_db, "ensure_current", finished_elsewhere)
        ec2 = FakeEC2()
        with pytest.raises(rem.RemediateError, match=f"request #{rid} is no longer approved: "):
            rem.apply_merge(st, ec2, ACCOUNT, rid, ACTOR)
        after = st._request(rid)
        assert (after["status"], after["note"], after["decided_by"]) == ("applied", "done", "the approver")
        assert not list(st.db.execute("SELECT 1 FROM audit WHERE action = 'request-cancelled'"))
        assert ec2.calls == []
    finally:
        st.close()


@pytest.mark.parametrize("who, account, state, form", [
    ("target", "999988887777", "synced", ACCOUNT + "/{}"),
    ("target", ACCOUNT, "desired", "{}"),
    ("member", ACCOUNT, "desired", "{}"),
], ids=["target-by-another-account", "target-by-a-rule-not-applied-yet", "member-by-a-rule-not-applied-yet"])  # fmt: skip
def test_proposing_a_merge_the_database_says_a_rule_names_is_refused_and_makes_no_request(world, who, account, state, form):
    c = world["console"]
    p = c.remediation(ACCOUNT, 90)
    m = p["merges"][0]
    gid = m["target"] if who == "target" else next(x["id"] for x in m["members"] if x["id"] != m["target"])
    name = next(x["name"] for x in m["members"] if x["id"] == gid)
    st = sg_db.Store(world["db"])
    with st:
        _name(st, account, m["region"], state, form.format(gid))
    st.close()
    body = {"account": ACCOUNT, "days": 90, "groups": [g["id"] for g in p["groups"]], "merges": [m["id"]]}
    # named the way the page lists the merge, with the group that is in the way in brackets
    said = rf"untick the merge of app-servers \+ app-servers-blue \({name} {gid}\) and propose again"
    with pytest.raises(sg_console.ConsoleError, match=said) as exc:
        c.remediate(body)
    assert exc.value.status == 400
    st = sg_db.Store(world["db"])
    try:
        assert st.requests() == []
    finally:
        st.close()
    assert sorted(r["kind"] for r in c.remediate({**body, "merges": []})["requests"]) == ["rules"]  # unticked: the rest goes


def test_flow_accounts_lists_read_accounts(world):
    rows = world["console"].flow_accounts()
    assert [r["account"] for r in rows] == [ACCOUNT] and rows[0]["status"] == "read"


def test_a_date_range_leaves_out_the_days_after_it(world):
    """Owner, 2026-11-25: evidence is From a date To a date, so a day under attack can be left out. A slice is used
    only when it lies wholly inside the range, and the plan says which range it used."""
    doc = world["doc"]
    first, last = rem.stored(doc)
    end = last - 2 * rem.DAY
    w, days = rem.window(doc, 90, first, end)
    assert w["chunks"] and all(c["e"] <= end and c["s"] >= first for c in w["chunks"])
    assert not any(c["e"] > end for c in w["chunks"])
    p = world["console"].remediation(ACCOUNT, 90, first, end)
    assert (p["from"], p["to"], p["stored_to"]) == (first, end, last)
    assert sg_console._date_range("2026-11-01", "2026-11-02") == (1793491200.0, 1793664000.0)  # To is included
    with pytest.raises(sg_console.ConsoleError):
        world["console"].remediation(ACCOUNT, 90, end, first)


def test_addresses_let_in_are_split_into_internal_and_external():
    assert rem._internal("10.0.0.0/8", 2**24) == 2**24
    assert rem._internal("sg-0abc", 12) == 12, "another security group is inside the VPC"
    assert rem._internal("8.8.8.0/24", 256) == 0
    every = rem._internal("0.0.0.0/0", 2**32)
    assert every == 2**24 + 2**20 + 2**16 + 2**22, "everyone includes all the private ranges"
    base = {"region": "eu-west-1", "group": "sg-1", "proto": "6", "from": 443, "to": 443}
    r = rem.plan_rule({**base, "source": "0.0.0.0/0", "status": "tighten", "allowed": 2**32,
                       "suggest": ["10.1.0.0/24", "52.1.2.3/32"], "suggest_size": 257})
    assert (r["internal"], r["addresses"] - r["internal"]) == (every, 2**32 - every)
    assert (r["new_internal"], r["new_addresses"] - r["new_internal"]) == (256, 1)
    gone = rem.plan_rule({**base, "source": "10.0.0.0/8", "status": "unused", "allowed": 2**24})
    assert (gone["internal"], gone["new_internal"]) == (2**24, 0)


def test_a_plan_is_kept_so_a_restarted_console_does_not_build_it_again(world, monkeypatch):
    first = world["console"].remediation(ACCOUNT, 90)
    built = []
    monkeypatch.setattr(sg_console, "_plan_job", lambda *a: built.append(a) or None)
    again = sg_console.Console(str(world["db"]), targets=world["console"].targets).remediation(ACCOUNT, 90)
    assert not built, "kept, not built again"
    assert again["totals"] == first["totals"] and len(again["groups"]) == len(first["groups"])
    other = sg_console.Console(str(world["db"]), targets=world["console"].targets).remediation(ACCOUNT, 30)
    assert built and other["status"] == "unknown", "another window is built"


def test_a_plan_is_built_in_another_process_and_a_second_request_waits_for_the_same_build(world, monkeypatch):
    import threading

    c = world["console"]
    monkeypatch.setattr(sg_console, "REPORTS_WAIT", False)
    calls, gate = [], threading.Event()

    class Pool:
        def apply_async(self, fn, args, callback=None, error_callback=None):
            calls.append(args)

            class R:
                def get(self, timeout=None):
                    gate.wait(5)
                    got = sg_console._plan_job(*args)
                    callback(got)  # gives back its place in the memory budget
                    return got

                def ready(self):
                    return gate.is_set()

            return R()

    c._plan_pool = Pool()
    got = []
    ts = [threading.Thread(target=lambda: got.append(c.remediation(ACCOUNT, 90))) for _ in range(2)]
    for t in ts:
        t.start()
    time.sleep(0.3)
    gate.set()
    for t in ts:
        t.join(10)
    assert len(calls) == 1, "one build for both requests"
    assert len(got) == 2 and got[0]["totals"] == got[1]["totals"]


def test_remediate_waits_and_says_so_where_every_hour_was_cut_at_the_row_limit(world):
    groups, assets = world["console"]._account_groups(ACCOUNT)
    full = rem.plan(world["doc"], 30, groups, assets)["totals"]
    for c in world["doc"]["chunks"]:
        c.update(st="cut", top=1)
    T = rem.plan(world["doc"], 30, groups, assets)["totals"]
    assert (T["narrowed"], T["removed"], T["urgent"]) == (0, 0, 0) and full["incomplete"] == 0
    assert T["wait"] == T["incomplete"] == full["wait"] + full["narrowed"] + full["removed"] > 10


def test_open_to_all_with_no_internet_traffic_is_critical():
    """'if someone has a 0.0.0.0 rule (external) and there is no traffic coming from external make this a
    critical change'."""
    import sg_review
    base = {"region": "eu-west-1", "group": "sg-1", "proto": "6", "from": 22, "to": 22, "allowed": 2**32}
    inside = rem.plan_rule({**base, "source": "0.0.0.0/0", "status": "tighten", "suggest": ["10.1.0.0/24"],
                            "suggest_size": 256, "ext": 0})
    assert inside["urgent"] and inside["external"] == 0
    assert not rem.plan_rule({**base, "source": "0.0.0.0/0", "status": "tighten", "suggest": ["10.1.0.0/24"],
                              "suggest_size": 256, "ext": 5})["urgent"], "the internet uses it"
    assert not rem.plan_rule({**base, "source": "0.0.0.0/0", "status": "incomplete", "ext": 0, "cut": True})["urgent"], "not known"
    assert not rem.plan_rule({**base, "source": "0.0.0.0/0", "status": "open", "ext": 0})["urgent"], "kept: web on a public LB"
    assert not rem.plan_rule({**base, "source": "10.0.0.0/8", "status": "unused", "ext": 0})["urgent"]
    assert rem.plan_rule({**base, "source": "::/0", "status": "unused", "ext": 0})["urgent"]
    assert rem.plan_rule({**base, "source": "41.0.0.0/8", "status": "unused", "ext": 0})["urgent"], "as open as /0"
    assert not rem.plan_rule({**base, "source": "41.0.0.0/17", "status": "unused", "ext": 0})["urgent"]
    assert rem.plan_rule({**base, "source": "41.0.0.0/8", "status": "unused", "ext": 0})["open"]
    assert not rem.plan_rule({**base, "source": "41.0.0.0/17", "status": "unused", "ext": 0})["open"]
    assert sg_review._external({"10.0.0.5": [3, 0], "100.64.1.1": [2, 0], "8.8.8.8": [4, 0], "fd00::1": [1, 0],
                                "203.0.113.7": [5, 0]}) == 9, "anything not private is from outside"


def test_a_merge_never_adds_a_port_open_to_the_internet():
    own = {("in", "6", 443, 443, "10.1.0.0/24")}
    for src in ("0.0.0.0/0", "0.0.0.0/1", "52.0.0.0/8", "::/0"):
        assert not rem._fits(own | {("in", "6", 443, 443, src)}, own | {("in", "6", 443, 443, src), ("in", "6", 8443, 8443, src)}), src
    assert rem._fits(own | {("in", "6", 443, 443, "52.0.0.0/17")},
                     own | {("in", "6", 443, 443, "52.0.0.0/17"), ("in", "6", 8443, 8443, "52.0.0.0/17")})


# An all-traffic rule from 10.0.0.0/8, narrowed by source to two /24s.
ALL_TRAFFIC = {"region": "eu-west-1", "group": "sg-db", "proto": "-1", "from": 0, "to": 65535, "source": "10.0.0.0/8",
               "allowed": 2**24, "status": "tighten", "suggest": ["10.1.2.0/24", "10.1.3.0/24"], "suggest_size": 512}


def _new(row: dict) -> list:
    return sorted((n["proto"], n["from"], n["to"], n["source"]) for n in row["new"])


def test_an_all_traffic_rule_used_only_on_tcp_is_narrowed_to_those_ports():
    r = rem.plan_rule({**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", 5432)]})
    assert r["action"] == "tighten"
    assert _new(r) == [("6", 1433, 1433, "10.1.2.0/24"), ("6", 1433, 1433, "10.1.3.0/24"),  # no ICMP: none was seen
                       ("6", 5432, 5432, "10.1.2.0/24"), ("6", 5432, 5432, "10.1.3.0/24")]
    assert (r["port_count"], r["new_ports"]) == (65536, 2), "all traffic counts as every port, not as one"
    used = rem.plan_rule({**ALL_TRAFFIC, "status": "used", "suggest": [], "ports_used": [("6", 1433), ("6", 1434)]})
    assert used["action"] == "ports" and _new(used) == [("6", 1433, 1434, "10.0.0.0/8")], \
        "sources in use: ports alone"


def test_an_all_traffic_rule_used_on_tcp_and_udp_gets_a_rule_per_protocol():
    r = rem.plan_rule({**ALL_TRAFFIC, "suggest": ["10.1.2.0/24"], "ports_used": [("17", 53), ("6", 53)]})
    assert _new(r) == [("17", 53, 53, "10.1.2.0/24"), ("6", 53, 53, "10.1.2.0/24")]



@pytest.mark.parametrize("icmp,v4,v6", [((), [], []), ((("1", 3, 4),), [("1", 3, 4)], [("58", 2, 0)]),
                                         ((("1", -1, -1),), [("1", -1, -1)], [("58", -1, -1)])])
def test_an_all_traffic_rule_gets_narrowed_icmp_and_an_ipv6_one_icmpv6(monkeypatch, icmp, v4, v6):
    """No ICMP by default. Opted in (NARROWED_ICMP), IPv6 path MTU discovery is ICMPv6 Packet Too Big (type 2): an
    IPv4 ICMP rule from an IPv6 range would match nothing, and ICMPv6 type 3 code 4 is not fragmentation needed."""
    monkeypatch.setattr(sg_tightener, "NARROWED_ICMP", icmp)
    four = rem.plan_rule({**ALL_TRAFFIC, "suggest": ["10.1.2.0/24"], "ports_used": [("6", 443)]})
    assert _new(four) == sorted([(*k, "10.1.2.0/24") for k in v4] + [("6", 443, 443, "10.1.2.0/24")])
    six = {**ALL_TRAFFIC, "source": "fd00::/8", "suggest": ["fd00:1::/64"], "ports_used": [("6", 443)]}
    assert _new(rem.plan_rule(six)) == sorted([(*k, "fd00:1::/64") for k in v6] + [("6", 443, 443, "fd00:1::/64")])
    assert four["new_ports"] == rem.plan_rule(six)["new_ports"] == 1, "ICMP adds no ports: TCP 443 alone"
    assert rem._tup("in", "58", 2, 0, "fd00:1::/64") == ("in", "icmpv6", 2, 0, "fd00:1::/64")

def test_an_all_traffic_rule_that_carried_icmp_stays_all_traffic_narrowed_by_source():
    r = rem.plan_rule({**ALL_TRAFFIC, "ports_used": [("1", 0), ("6", 1433)]})
    assert r["action"] == "tighten" and _new(r) == [("-1", 0, 65535, "10.1.2.0/24"), ("-1", 0, 65535, "10.1.3.0/24")]
    other = rem.plan_rule({**ALL_TRAFFIC, "ports_used": [("6", 1433), ("47", 0)]})  # GRE
    assert {n["proto"] for n in other["new"]} == {"-1"}, "any protocol but TCP and UDP keeps it all traffic"
    assert rem.plan_rule({**ALL_TRAFFIC, "status": "used", "suggest": [], "ports_used": [("1", 0)]})["action"] == "keep"


def test_a_port_seen_from_ephemeral_up_keeps_the_whole_high_range():
    """Ports from EPHEMERAL up, where sg_review folds them, are mostly replies, but a flow log cannot tell them
    from a service listening there (Windows dynamic RPC): the protocol keeps EPHEMERAL to 65535, one range."""
    r = rem.plan_rule({**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", sg_review.EPHEMERAL)]})
    assert {(p, a, b) for p, a, b, _s in _new(r)} == {("6", 1433, 1433), ("6", 32768, 65535)}
    only = rem.plan_rule({**ALL_TRAFFIC, "ports_used": [("6", sg_review.EPHEMERAL), ("17", sg_review.EPHEMERAL)]})
    assert {n["proto"] for n in only["new"]} == {"-1"}, "replies alone: no port to narrow to, all traffic by source"


def test_ports_that_would_take_a_group_past_its_rules_are_left_as_they_are():
    x = {**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", 5432)]}
    groups = {"eu-west-1": {"sg-db": {"in": {("in", "-1", -1, -1, "10.0.0.0/8"): ""}}}}
    rs = [rem.plan_rule(x)]
    assert rem._within_limit("eu-west-1", "sg-db", rs, [x], groups, 4) == rs, "2 sources x 2 ports fit in four"
    (got,) = rem._within_limit("eu-west-1", "sg-db", rs, [x], groups, 3)
    assert _new(got) == [("-1", 0, 65535, "10.1.2.0/24"), ("-1", 0, 65535, "10.1.3.0/24")]
    assert got["note"].endswith("Ports left as they are: narrowing them too would give the group 4 rules, more than 3.")


def test_only_the_rules_whose_ports_multiply_them_go_back_to_source_only():
    x = {**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", 5432)]}  # 2 sources x 2 ports: 4 rules
    web = {**ALL_TRAFFIC, "proto": "6", "source": "10.9.0.0/24", "allowed": 256, "status": "used", "suggest": [],
           "ports_used": [("6", 443)]}  # TCP 0-65535 used on 443 alone: one rule for one
    groups = {"eu-west-1": {"sg-db": {"in": {("in", "-1", -1, -1, "10.0.0.0/8"): "", ("in", "tcp", 0, 65535, "10.9.0.0/24"): ""}}}}
    rs = [rem.plan_rule(x), rem.plan_rule(web)]
    got = rem._within_limit("eu-west-1", "sg-db", rs, [x, web], groups, 4)
    assert {n["proto"] for n in got[0]["new"]} == {"-1"} and "more than 4" in got[0]["note"]
    assert got[1] is rs[1] and got[1]["action"] == "ports" and not got[1]["note"], "adds no rule: keeps its port"
    short = rem._within_limit("eu-west-1", "sg-db", rs, [x, web], groups, 2)  # 3 is the least it can come to
    assert short[1] is rs[1], "giving its port up would not bring the group any nearer: it keeps it"


def test_ports_stay_narrowed_when_source_only_would_need_as_many_rules():
    """The group already holds the TCP rules port narrowing writes: with ports it is 4 rules, by source only 6."""
    x = {**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", 5432)]}
    held = {("in", "tcp", p, p, c): "" for p in (1433, 5432) for c in ("10.1.2.0/24", "10.1.3.0/24")}
    groups = {"eu-west-1": {"sg-db": {"in": {("in", "-1", -1, -1, "10.0.0.0/8"): "", **held}}}}
    rs = [rem.plan_rule(x)]
    assert rem._within_limit("eu-west-1", "sg-db", rs, [x], groups, 3) == rs


def test_rules_go_back_to_source_only_one_at_a_time_until_the_group_fits():
    """The group already holds the TCP rules a's ports write: with ports on both it is 8 rules, by source only on
    both 8, and with a's ports and b by source only 6, which fits in 7. Only b gives its ports up."""
    a = {**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", 5432)]}
    b = {**ALL_TRAFFIC, "source": "172.16.0.0/12", "allowed": 2**20, "suggest": ["172.16.2.0/24", "172.16.3.0/24"],
         "ports_used": [("6", 22), ("6", 443)]}
    held = {("in", "tcp", p, p, c): "" for p in (1433, 5432) for c in ("10.1.2.0/24", "10.1.3.0/24")}
    groups = {"eu-west-1": {"sg-db": {"in": {("in", "-1", -1, -1, "10.0.0.0/8"): "",
                                             ("in", "-1", -1, -1, "172.16.0.0/12"): "", **held}}}}
    rs = [rem.plan_rule(a), rem.plan_rule(b)]
    got = rem._within_limit("eu-west-1", "sg-db", rs, [a, b], groups, 7)
    assert got[0] is rs[0] and {n["proto"] for n in got[0]["new"]} == {"6"}, "a keeps its ports"
    assert {n["proto"] for n in got[1]["new"]} == {"-1"} and "8 rules, more than 7" in got[1]["note"]
    assert len(rem.after({"region": "eu-west-1", "id": "sg-db", "rules": got}, groups)) == 6


def test_the_rule_whose_ports_cost_most_goes_first_and_as_many_go_as_it_takes():
    """a's two ports from two sources are 4 rules (2 by source only), b's three are 6 (2): 10 in all. At 8, b
    alone goes, not a first (a alone would fit too); at 4 both go, one at a time."""
    a = {**ALL_TRAFFIC, "ports_used": [("6", 1433), ("6", 5432)]}
    b = {**ALL_TRAFFIC, "source": "172.16.0.0/12", "allowed": 2**20, "suggest": ["172.16.2.0/24", "172.16.3.0/24"],
         "ports_used": [("6", 22), ("6", 443), ("6", 8443)]}
    groups = {"eu-west-1": {"sg-db": {"in": {("in", "-1", -1, -1, "10.0.0.0/8"): "", ("in", "-1", -1, -1, "172.16.0.0/12"): ""}}}}
    rs = [rem.plan_rule(a), rem.plan_rule(b)]
    eight = rem._within_limit("eu-west-1", "sg-db", rs, [a, b], groups, 8)
    assert eight[0] is rs[0] and {n["proto"] for n in eight[1]["new"]} == {"-1"}
    four = rem._within_limit("eu-west-1", "sg-db", rs, [a, b], groups, 4)
    assert [{n["proto"] for n in r["new"]} for r in four] == [{"-1"}, {"-1"}]
    c = {**a, "source": "192.168.0.0/16", "allowed": 2**16, "suggest": ["192.168.2.0/24", "192.168.3.0/24"]}
    groups["eu-west-1"]["sg-db"]["in"][("in", "-1", -1, -1, "192.168.0.0/16")] = ""
    rs.append(rem.plan_rule(c))  # 14 rules; at 8, b then a go, and c, which need not, keeps its ports
    eight = rem._within_limit("eu-west-1", "sg-db", rs, [a, b, c], groups, 8)
    assert [{n["proto"] for n in r["new"]} for r in eight] == [{"-1"}, {"-1"}, {"6"}]


def test_rules_writing_the_same_ports_go_back_to_source_only_together():
    """a and b both narrow to TCP 1433 and 5432 from 10.1.2.0/24: either alone by source only adds a rule, as
    the other still writes the ports; both together fit."""
    one = {**ALL_TRAFFIC, "suggest": ["10.1.2.0/24"], "suggest_size": 256, "ports_used": [("6", 1433), ("6", 5432)]}
    a, b = {**one, "source": "10.0.0.0/8"}, {**one, "source": "10.1.0.0/16", "allowed": 2**16}
    groups = {"eu-west-1": {"sg-db": {"in": {("in", "tcp", 22, 22, "10.9.0.0/24"): "", ("in", "tcp", 443, 443, "10.9.0.0/24"): "",
                                             ("in", "-1", -1, -1, "10.0.0.0/8"): "", ("in", "-1", -1, -1, "10.1.0.0/16"): ""}}}}
    rs = [rem.plan_rule(a), rem.plan_rule(b)]
    got = rem._within_limit("eu-west-1", "sg-db", rs, [a, b], groups, 3)
    assert len(rem.after({"region": "eu-west-1", "id": "sg-db", "rules": got}, groups)) == 3
    assert all("more than 3" in r["note"] for r in got)
    web = {**ALL_TRAFFIC, "proto": "6", "source": "10.9.0.0/24", "allowed": 256, "status": "used", "suggest": [],
           "ports_used": [("6", 443)]}  # TCP 0-65535 used on 443 alone: one rule for one, it saves nothing
    groups["eu-west-1"]["sg-db"]["in"] = {**groups["eu-west-1"]["sg-db"]["in"], ("in", "tcp", 0, 65535, "10.9.0.0/24"): ""}
    del groups["eu-west-1"]["sg-db"]["in"][("in", "tcp", 443, 443, "10.9.0.0/24")]
    rs.append(rem.plan_rule(web))
    got = rem._within_limit("eu-west-1", "sg-db", rs, [a, b, web], groups, 3)
    assert len(rem.after({"region": "eu-west-1", "id": "sg-db", "rules": got}, groups)) == 3
    assert got[2] is rs[2], "going with the others would save nothing: it keeps its port"
