"""sg_console: the local web console. Who may talk to it, and the propose -> approve flow through its API."""

from __future__ import annotations

import http.client
import json
import threading
import time

import pytest

import sg_console
import sg_db
import sg_ipintel as ipintel
import sg_review
import sg_review_demo as demo

ACCOUNT, REGION, GID = "111122223333", "eu-west-1", "sg-0aaa000000000001"


class FakeTargets:
    def __init__(self, actor):
        self.actor, self.account = actor, ACCOUNT

    def session(self, account):
        raise AssertionError("these tests do not reach AWS")


@pytest.fixture
def console(tmp_path):
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path / "data")
    db = tmp_path / "sg.db"
    st = sg_db.Store(db)
    with st:
        st.import_region(ACCOUNT, REGION, {GID: {"name": "web", "vpc": "vpc-1", "description": "web tier", "rules": {
            (sg_db.IN, "tcp", 443, 443, "10.0.0.0/16"): "lb"}}}, "arn:aws:sts::111122223333:assumed-role/Admin/alice")
        st.name_account(ACCOUNT, "payments-prod")
    st.close()
    targets = FakeTargets("arn:aws:sts::111122223333:assumed-role/Admin/alice")
    c = sg_console.Console(str(db), targets=targets)
    httpd, token = sg_console.serve(c, 0, "t0ken")
    port = httpd.server_address[1]
    # serve() built the Host check for port 0; rebuild it for the real one.
    httpd.RequestHandlerClass = sg_console.make_handler(c, token, port)
    th = threading.Thread(target=httpd.serve_forever, daemon=True)
    th.start()
    yield {"port": port, "token": token, "targets": targets, "db": db}
    httpd.shutdown()
    httpd.server_close()
    ipintel.set_data_dir(old)


def _req(port, method, path, body=None, header=True, host=None, ctype="application/json", extra=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Host": host or f"127.0.0.1:{port}", **(extra or {})}
    if body is not None:
        h["Content-Type"] = ctype
        if header:
            h["X-SG-Token"] = "t0ken"
    conn.request(method, path, json.dumps(body) if body is not None else None, h)
    r = conn.getresponse()
    data = r.read()
    try:
        out = json.loads(data)
    except ValueError:
        out = data.decode()
    return r.status, out, dict(r.getheaders())


def test_the_page_opens_without_a_token_and_other_sites_are_refused(console):
    p = console["port"]
    status, _, headers = _req(p, "GET", "/?token=from-an-old-bookmark")
    assert status == 303 and headers["Location"] == "/" and "Set-Cookie" not in headers
    assert _req(p, "GET", "/api/state", extra={"Sec-Fetch-Site": "same-origin"})[0] == 200
    assert _req(p, "GET", "/api/state", extra={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert _req(p, "GET", "/api/state", extra={"Sec-Fetch-Site": "same-site"})[0] == 403
    assert _req(p, "GET", "/api/state", extra={"Origin": "https://evil.example"})[0] == 403
    status, page, headers = _req(p, "GET", "/", extra={"Sec-Fetch-Site": "none"})
    assert status == 200 and "Security Group Console" in page
    assert "{{" not in page, "nonce and token are filled in"
    csp = headers["Content-Security-Policy"]
    nonce = csp.split("'nonce-")[1].split("'")[0]
    assert f'nonce="{nonce}"' in page and "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert headers["X-Frame-Options"] == "DENY"


def test_a_profile_is_only_read_for_an_account_id_so_it_cannot_name_the_kept_sign_in(console):
    import sg_store

    sg_store.File(ipintel.DATA_DIR / "sso.json").write_text(json.dumps({"token": {"access": "made-up-token"}}))
    p = console["port"]
    for account in ("../sso", "%2e%2e%2fsso", "..%5Csso", f"{ACCOUNT}/../../sso", "sso"):
        status, body, _ = _req(p, "GET", f"/api/profile?account={account}")
        assert status == 400 and "12-digit" in body["error"] and "made-up-token" not in json.dumps(body), account
    assert _req(p, "POST", "/api/profile", {"account": "../sso"})[0] == 400
    assert _req(p, "GET", f"/api/profile?account={ACCOUNT}")[1] == {"account": ACCOUNT, "stale": True}


def test_a_kept_plan_is_only_named_by_an_account_id():
    with pytest.raises(KeyError):
        sg_console._plan_file("../sso")
    assert sg_console._plan_file(ACCOUNT).key.endswith(f"plans/{ACCOUNT}.json")


def test_another_host_name_is_refused_so_dns_rebinding_cannot_reach_it(console):
    p = console["port"]
    assert _req(p, "GET", "/api/state", host=f"evil.example:{p}")[0] == 421
    assert _req(p, "POST", "/api/decide", {"id": 1, "action": "approve"}, host="evil.example")[0] == 421


def test_a_change_needs_the_header_and_json_so_another_page_cannot_post_one(console):
    p = console["port"]
    body = {"id": 1, "action": "approve"}
    assert _req(p, "POST", "/api/decide", body, header=False)[0] == 403
    assert _req(p, "POST", "/api/decide", body, extra={"Sec-Fetch-Site": "cross-site"})[0] == 403
    assert _req(p, "POST", "/api/decide", body, extra={"Origin": "https://evil.example"})[0] == 403
    assert _req(p, "POST", "/api/decide", body, extra={"Origin": f"http://127.0.0.1:{p}"})[0] != 403
    assert _req(p, "POST", "/api/decide", body, ctype="text/plain")[0] == 415


def test_propose_then_a_different_person_approves_through_the_api(console):
    p, t = console["port"], console["targets"]
    status, state, _ = _req(p, "GET", "/api/state")
    assert status == 200 and state["approvals"] is True
    assert state["accounts"][0]["name"] == "payments-prod"
    assert state["accounts"][0]["regions"][0]["groups"] == 1 and state["verify"]["ok"]

    change = {"group": GID, "op": "add", "rule": {"direction": "in", "proto": "tcp", "from": 8443, "to": 8443,
                                                  "source": "10.1.0.0/24", "description": "admin"}}
    assert _req(p, "POST", "/api/propose", {"account": ACCOUNT, "region": REGION, "reason": "", "changes": [change]})[0] == 409
    status, res, _ = _req(p, "POST", "/api/propose", {"account": ACCOUNT, "region": REGION, "reason": "admin port",
                                                      "ticket": "CHG-9", "changes": [change]})
    assert status == 200 and res["status"] == "pending"
    rid = res["id"]

    status, err, _ = _req(p, "POST", "/api/decide", {"id": rid, "action": "approve"})
    assert status == 409 and "different person" in err["error"]

    t.actor = "arn:aws:sts::111122223333:assumed-role/Admin/bob"
    assert _req(p, "POST", "/api/decide", {"id": rid, "action": "reject"})[0] == 409, "a rejection needs a note"
    status, res, _ = _req(p, "POST", "/api/decide", {"id": rid, "action": "approve", "note": "ok"})
    assert status == 200 and res["status"] == "approved"

    _, groups, _ = _req(p, "GET", f"/api/groups?account={ACCOUNT}&region={REGION}")
    states = {(r["from"], r["state"]) for r in groups[0]["rules"]}
    assert (8443, "want") in states and (443, "both") in states
    _, pending, _ = _req(p, "GET", "/api/requests?status=approved")
    assert [r["id"] for r in pending] == [rid]
    _, drift, _ = _req(p, "GET", f"/api/drift?account={ACCOUNT}&region={REGION}")
    assert [(d["change"], d["apply"]) for d in drift] == [(f"approved in request #{rid}, not applied yet", "adds it")]

    _, log, _ = _req(p, "GET", "/api/audit?q=chg-9")
    acts = [e["action"] for e in log]
    assert {"request-proposed", "request-approved", "desired-changed"} <= set(acts)
    assert acts.index("request-approved") < acts.index("request-proposed"), "newest first"


@pytest.mark.parametrize("rid", [0, "0"])  # the page sends a number; a string id is read the same way
def test_request_zero_is_refused_by_every_endpoint_that_takes_a_request(console, rid):
    p, t = console["port"], console["targets"]
    change = {"group": GID, "op": "add", "rule": {"direction": "in", "proto": "tcp", "from": 8443, "to": 8443,
                                                  "source": "10.1.0.0/24", "description": "admin"}}
    real = _req(p, "POST", "/api/propose", {"account": ACCOUNT, "region": REGION, "reason": "admin port",
                                            "changes": [change]})[1]["id"]  # fmt: skip
    before = len(_req(p, "GET", "/api/audit")[1])
    calls = [("/api/decide", {"action": "cancel"})]  # as alice, who proposed it
    calls += [("/api/decide", {"action": "approve"}), ("/api/decide", {"action": "reject", "note": "no"}),
              ("/api/block-apply", {}), ("/api/merge-apply", {}), ("/api/asset-apply", {})]  # fmt: skip
    for path, body in calls:
        status, err, _ = _req(p, "POST", path, {"id": rid, **body})
        assert status == 409 and "no change request #0" in err["error"], (path, body, status, err)
        t.actor = "arn:aws:sts::111122223333:assumed-role/Admin/bob"  # everything after the cancel as someone else
    assert [(r["id"], r["status"]) for r in _req(p, "GET", "/api/requests")[1]] == [(real, "pending")]
    assert _req(p, "GET", f"/api/drift?account={ACCOUNT}&region={REGION}")[1] == []
    assert len(_req(p, "GET", "/api/audit")[1]) == before


def test_bad_input_is_a_400_not_a_traceback(console):
    p = console["port"]
    assert _req(p, "POST", "/api/propose", {"account": ACCOUNT, "region": REGION, "reason": "x",
                                            "changes": [{"group": GID, "op": "add", "rule": {}}]})[0] == 400
    assert _req(p, "POST", "/api/decide", {"id": "x", "action": "approve"})[0] == 400
    assert _req(p, "GET", "/api/refused?range=2y")[0] == 400
    assert _req(p, "GET", "/api/refused?range=1y")[0] == 200
    assert _req(p, "GET", "/api/nope")[0] == 404


def test_rejected_traffic_across_every_account_read(console):
    p = console["port"]
    _, empty, _ = _req(p, "GET", "/api/refused?range=1w")
    assert empty["rows"] == []
    doc = demo.build_doc(demo.ACCOUNT, time.time(), 7)
    doc["name"] = "demo-prod"
    sg_review.save(doc)
    status, got, _ = _req(p, "GET", "/api/refused?range=1w")
    assert status == 200 and got["rows"]
    assert got["accounts"][0]["account"] == demo.ACCOUNT and got["accounts"][0]["refused"] > 0
    assert got["accounts"][0]["covered"] == 1.0 and got["accounts"][0]["first"]
    _, year, _ = _req(p, "GET", "/api/refused?range=1y")
    assert 0 < year["accounts"][0]["covered"] < 0.1  # a week of a year: the page says what has no data
    ranks = [sg_review.SEV_RANK[r["sev"]] for r in got["rows"]]
    assert ranks == sorted(ranks), "worst verdict first"
    assert {"src", "port", "verdict", "groups", "account_name"} <= set(got["rows"][0])


def test_risk_overview_compares_every_account_read(console):
    p = console["port"]
    assert _req(p, "GET", "/api/macro?range=2y")[0] == 400
    _, empty, _ = _req(p, "GET", "/api/macro?range=1m")
    assert empty["accounts"] == [] and empty["kinds"] and empty["types"]
    for acct, name, days in ((demo.ACCOUNT, "demo-prod", 30), ("444455556666", "data-prod", 14)):
        doc = demo.build_doc(acct, time.time(), days)
        doc["name"] = name
        sg_review.save(doc)
    status, got, _ = _req(p, "GET", "/api/macro?range=1m")
    assert status == 200 and {a["account"] for a in got["accounts"]} == {demo.ACCOUNT, "444455556666"}
    a = next(x for x in got["accounts"] if x["account"] == demo.ACCOUNT)
    assert a["name"] == "demo-prod" and a["mode"] == "surveillance"
    assert a["over_now"] > 0 and abs(sum(a["over_by_cat"].values()) - a["over_now"]) <= 1
    assert abs(sum(a["over_by_type"].values()) - a["over_now"]) <= 1
    assert all(len(v) == len(a["bins"]) for v in a["over_series"].values()) and len(a["high_series"]) == len(a["bins"])
    assert a["open_risky"] >= 1 and all(r["ports"] and r["service"] for r in a["open_risky_list"])
    assert a["high_active"] >= 1 and a["high_refused"] >= 1
    assert a["external_refused"] + a["internal_refused"] <= a["refused"] + 1
    impact = [r["never"] * max(1, r["enis"]) for r in a["top_rules"]]
    assert impact and impact == sorted(impact, reverse=True), "biggest wins first: never seen times assets reached"
    # over-exposure per asset, rated red / amber / green
    assert got["rag"] == {"green_max": sg_review.RAG_GREEN_MAX, "amber_max": sg_review.RAG_AMBER_MAX}
    assert a["assets_total"] == sum(a["asset_rag"].values()) == len(a["assets"]) > 0
    by_eni = {x["eni"]: x for x in a["assets"]}
    assert by_eni["eni-0leg1"]["rag"] == "red" and by_eni["eni-0leg1"]["open_risky"], "RDP open to the internet is red"
    assert by_eni["eni-0app1"]["over"] > sg_review.RAG_AMBER_MAX and by_eni["eni-0app1"]["rag"] == "red"
    assert by_eni["eni-0alb1"]["rag"] == "green", "open on 443 is listed, not counted"
    assert all(sum(a["asset_rag_series"][k][i] for k in a["asset_rag"]) == a["assets_total"] for i in range(len(a["bins"])))
    assert a["rag"] == "red" and a["over_start"] == a["over_total_series"][0]
    assert set(a["attention"]) >= {"critical", "high", "medium"}
    again = _req(p, "GET", "/api/macro?range=1m")[1]
    assert again["accounts"] == got["accounts"], "cached while the read has not changed"


def test_remediate_has_a_box_to_find_an_account():
    page = sg_console.ASSET.read_text(encoding="utf-8")
    assert 'id="xFind"' in page and '$("xFind").value' in page


def test_the_page_has_the_risk_overview():
    page = sg_console.ASSET.read_text(encoding="utf-8")
    for needle in ('data-tab="macro"', 'id="tab-macro"', 'id="mHeat"', 'id="mOwner"', 'id="mOverTime"', 'id="mExposure"',
                   'id="mLetIn"', 'id="mBlind"', "/api/macro", 'data-tab="over"', 'id="oTiles"', 'id="oAccounts"',
                   'id="oAssets"', 'id="oRagTime"', 'id="oWins"', 'id="mFocus"', 'id="mOwn"', 'id="mOwnTag"', 'data-lens="external"',
                   'data-lens="saas"', 'data-lens="internal"'):
        assert needle in page


def test_overview_shows_each_accounts_mode_and_assets(console):
    p = console["port"]
    _, state, _ = _req(p, "GET", "/api/state")
    acct = state["accounts"][0]
    assert acct["mode"] == "surveillance", "every account starts in surveillance mode"
    assert acct["regions"][0]["permissions"] is None and acct["regions"][0]["assets"] == 0
    st = sg_db.Store(console["db"])
    with st:
        st.set_mode(ACCOUNT, "enforce", "arn:aws:sts::111122223333:assumed-role/Admin/alice", "ready")
    st.close()
    _, state, _ = _req(p, "GET", "/api/state")
    assert state["accounts"][0]["mode"] == "enforce"
    assert _req(p, "GET", f"/api/assets?account={ACCOUNT}&region={REGION}")[1] == []
    assert _req(p, "GET", "/api/asset-history?eni=eni-1")[1] == []


def test_rejected_traffic_tab_has_new_ipv6_and_origin_filters():
    import pathlib

    page = pathlib.Path(__file__).resolve().parents[2].joinpath("assets", "sg_console.html").read_text(encoding="utf-8")
    for needle in ('id="fNew"', 'id="fWhere"', "r.new", "r.v6", "r.internal", "r.scan", "first seen"):
        assert needle in page, needle


def test_an_asset_request_shows_flows_logged_by_an_interface_that_is_gone():
    import pathlib

    page = pathlib.Path(__file__).resolve().parents[2].joinpath("assets", "sg_console.html").read_text(encoding="utf-8")
    assert "(r.changes.logged_by_missing_interface || []).length ?" in page
    assert "were logged by an interface that is gone" in page
    assert "(r.changes.unread_objects || []).length ?" in page
    assert "S3 flow-log object(s) that could not be read: a source seen only in them looks unused here</li>" in page


def test_review_page_is_served_with_the_nonce_and_can_propose_its_plan(console):
    p = console["port"]
    status, body, _ = _req(p, "GET", f"/review?account={demo.ACCOUNT}")
    assert status == 404 and "sg_review" in body["error"]
    doc = demo.build_doc(demo.ACCOUNT, time.time(), 30)  # rules are fitted only from 30 days or more
    sg_review.save(doc)
    status, page, headers = _req(p, "GET", f"/review?account={demo.ACCOUNT}")
    assert status == 200 and 'id="fitWrap"' in page
    nonce = headers["Content-Security-Policy"].split("'nonce-", 1)[1].split("'", 1)[0]
    assert page.count(f'<script nonce="{nonce}">') == 2 and "<script>" not in page
    assert "connect-src 'self'" in page and "connect-src 'none'" not in page
    data = json.loads(page.split('<script type="application/json" id="data">', 1)[1].split("</script>", 1)[0])
    assert data["console"] == {"token": "t0ken"} and data["fit"]["rules"]
    st = sg_db.Store(console["db"])
    with st:
        st.import_region(demo.ACCOUNT, REGION, {"sg-0app0000000000001": {"name": "app", "vpc": "vpc-1", "description": "",
                         "rules": {(sg_db.IN, "tcp", 443, 443, "10.0.0.0/8"): "callers"}}}, "alice")  # fmt: skip
    st.close()
    _, state, _ = _req(p, "GET", "/api/state")
    assert {a["account"]: a["reviewed"] for a in state["accounts"]} == {ACCOUNT: False, demo.ACCOUNT: True}
    # What the page posts (fitPropose): proto as a number, one change per range.
    change = lambda op, src: {"group": "sg-0app0000000000001", "op": op, "rule": {
        "direction": "in", "proto": "6", "from": 443, "to": 443, "source": src, "description": "callers"}}
    status, got, _ = _req(p, "POST", "/api/propose", {"account": demo.ACCOUNT, "region": REGION, "reason": "fitted",
                                                       "changes": [change("remove", "10.0.0.0/8"), change("add", "10.20.1.0/24")]})  # fmt: skip
    assert status == 200 and got["status"] == "pending", got


def test_groups_on_no_interface_are_left_out_of_the_counts_and_flagged(console):
    import sg_assets

    r2 = "eu-west-2"
    st = sg_db.Store(console["db"])
    with st:
        st.import_region(ACCOUNT, r2, {"sg-0ccc000000000003": {"name": "app", "vpc": "vpc-2", "description": "", "rules": {
            (sg_db.IN, "tcp", 443, 443, "10.0.0.0/16"): ""}}, "sg-0bbb000000000002": {"name": "old", "vpc": "vpc-2",
            "description": "", "rules": {(sg_db.IN, "tcp", 22, 22, "0.0.0.0/0"): ""}}},
            "arn:aws:sts::111122223333:assumed-role/Admin/alice")  # fmt: skip
    st.close()
    p = console["port"]

    def region():
        _, state, _ = _req(p, "GET", "/api/state")
        return next(r for r in state["accounts"][0]["regions"] if r["region"] == r2)

    assert region()["groups"] == 2, "interfaces never read: every group counts"
    st = sg_db.Store(console["db"])
    with st:
        sg_assets.observe_assets(st, ACCOUNT, r2, [{"eni": "eni-1", "instance": "i-1", "asg": "", "kind": "instance",
                                                    "vpc_id": "vpc-2", "ips": ["10.0.0.5"], "groups": ["sg-0ccc000000000003"],
                                                    "description": ""}], "alice")  # fmt: skip
    st.close()
    r = region()
    assert r["groups"] == 1 and r["rules"] == 1 and r["unused"] == 1
    groups = {g["name"]: g["enis"] for g in _req(p, "GET", f"/api/groups?account={ACCOUNT}&region={r2}")[1]}
    assert groups == {"app": 1, "old": 0}


def test_changed_outside_the_tool_is_explained_rule_by_rule(console):
    r2 = "eu-west-3"
    gid = "sg-0ddd000000000004"
    keep, extra = (sg_db.IN, "tcp", 443, 443, "10.0.0.0/16"), (sg_db.IN, "tcp", 5432, 5432, "100.65.0.0/16")
    st = sg_db.Store(console["db"])
    with st:
        st.import_region(ACCOUNT, r2, {gid: {"name": "db", "vpc": "vpc-3", "description": "", "rules": {keep: "web"}}},
                         "arn:aws:sts::111122223333:assumed-role/Admin/alice")  # fmt: skip
        st.observe(ACCOUNT, r2, {gid: {"name": "db", "vpc": "vpc-3", "description": "", "rules": {extra: "eks"}}},
                   "alice", who=lambda g: "bob")  # fmt: skip
    st.close()
    p = console["port"]
    _, state, _ = _req(p, "GET", "/api/state")
    assert next(r for r in state["accounts"][0]["regions"] if r["region"] == r2)["pending"] == 2
    _, drift, _ = _req(p, "GET", f"/api/drift?account={ACCOUNT}&region={r2}")
    got = {(d["change"], d["rule"], d["apply"], d["keep"], d["by"], d["name"]) for d in drift}
    assert got == {("added in AWS", sg_db.rule_text(extra), "removes it again", "keeps it", "bob", "db"),
                   ("removed in AWS", sg_db.rule_text(keep), "adds it back", "leaves it removed", "bob", "db")}
    assert all(d["noticed"] for d in drift)
    assert _req(p, "GET", f"/api/drift?account={ACCOUNT}")[0] == 400


def test_spend_is_read_for_every_account_with_credits_left_out():
    calls = []

    class Ce:
        def get_cost_and_usage(self, **kw):
            calls.append(kw)
            page = [{"Groups": [{"Keys": ["111111111111"], "Metrics": {"UnblendedCost": {"Amount": "60.5"}}}]}]
            if "NextPageToken" not in kw:
                return {"ResultsByTime": page, "NextPageToken": "n"}
            return {"ResultsByTime": page + [{"Groups": [{"Keys": ["222222222222"], "Metrics": {"UnblendedCost": {"Amount": "5"}}}]}]}

    assert sg_review.account_spend(Ce()) == {"111111111111": 121.0, "222222222222": 5.0}
    assert calls[0]["Filter"]["Not"]["Dimensions"]["Values"] == ["Credit", "Refund"] and len(calls) == 2


def test_the_owner_comes_from_the_first_owner_like_tag():
    assert sg_review.owner_of([{"Key": "team", "Value": "core"}, {"Key": "Business-Owner", "Value": "Jo"}]) == "Jo"
    assert sg_review.owner_of([{"Key": "Owner", "Value": "  "}, {"Key": "Team", "Value": "core"}]) == "core"
    assert sg_review.owner_of([{"Key": "CostCentre", "Value": "1"}]) == "" and sg_review.owner_of([]) == ""
    people = [{"Key": "Linked Executive", "Value": "Exec"}, {"Key": "Divisional Head", "Value": "Div"},
              {"Key": "Responsible Manager", "Value": "Mgr"}, {"Key": "Platform Custodian", "Value": "Cus"}]
    assert sg_review.owner_of(people) == "Cus", "the most junior person named, not the executive"
    assert sg_review.owner_of(people[:3]) == "Mgr"


def test_the_risk_charts_get_each_accounts_spend_and_owner(tmp_path, monkeypatch):
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path / "data")
    try:
        class Org:
            def get_paginator(self, name):
                class P:
                    def paginate(self, ResourceId):
                        return [{"Tags": [{"Key": "Owner", "Value": "Jo"}] if ResourceId == "1" else []}]
                return P()

        class Auth:
            def chosen(self):
                return []

            def org_spend(self):
                return {"1": 250.0}

            def org_client(self):
                return Org()

        c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"), sso=Auth())
        spend, owners, pending, why = c._facts(["1", "2"])
        assert spend == {"1": 250.0} and pending and not why
        c._owner_thread.join(5)
        spend, owners, pending, _ = c._facts(["1", "2"])
        assert {a: v["owner"] for a, v in owners.items()} == {"1": "Jo", "2": ""} and not pending, "looked up once, kept a day"
        assert owners["1"]["tags"] == {"Owner": "Jo"}, "every tag is kept: the page groups risk by any of them"

        class NoCosts(Auth):
            def org_spend(self):
                raise RuntimeError("AccessDenied")

        c2 = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"), sso=NoCosts())
        spend, _, _, why = c2._facts(["1"])
        assert spend is None and "AccessDenied" in why
    finally:
        ipintel.set_data_dir(old)


def _demo_store(tmp_path):
    """The demo account read by sg_review, and its groups in the console's database."""
    ipintel.set_data_dir(tmp_path / "data")
    doc = demo.build_doc(demo.ACCOUNT, time.time(), 90)
    sg_review.save(doc)
    st = sg_db.Store(tmp_path / "sg.db")
    with st:
        for region, x in doc["regions"].items():
            groups = {}
            for gid, g in x["snapshot"]["groups"].items():
                rules = {}
                for r in g["rules"]:
                    for c in list(r.get("cidrs") or []) + list(r.get("cidrs6") or []):
                        rules[(sg_db.IN, sg_db._proto(r["proto"]), r["from"], r["to"], c)] = ""
                groups[gid] = {"name": g["name"], "vpc": g["vpc"], "description": "", "rules": rules}
            st.import_region(demo.ACCOUNT, region, groups, "arn:aws:sts::111122223333:assumed-role/Admin/alice")
    st.close()
    return sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("arn:aws:sts::111122223333:assumed-role/Admin/alice"))


def test_tighten_and_the_narrowing_settings_have_their_own_post_routes(console, tmp_path, monkeypatch):
    monkeypatch.setattr(sg_review, "_prefs_file", lambda: tmp_path / "tighten.json")
    monkeypatch.setattr(sg_review, "_prefs_seen", (None, {}))
    p = console["port"]
    # /api/tighten proposes the plan; it needs the flow logs read first (it used to answer as the settings did)
    status, err, _ = _req(p, "POST", "/api/tighten", {"account": ACCOUNT, "region": REGION})
    assert status == 409 and "flow logs" in err["error"]
    status, got, _ = _req(p, "POST", "/api/tighten/prefs", {"max_rules": 120})
    assert status == 200 and got["max_rules"] == 120
    assert _req(p, "GET", "/api/tighten")[1]["max_rules"] == 120


def test_the_plan_gives_each_rule_its_new_rule_and_what_it_takes_away(tmp_path):
    old = ipintel.DATA_DIR
    try:
        c = _demo_store(tmp_path)
        plan = c.verdicts(demo.ACCOUNT, REGION)
        assert plan["read"] and plan["rules"]
        by = {r["action"] for r in plan["rules"]}
        assert {"tighten", "remove"} <= by
        t = next(r for r in plan["rules"] if r["action"] == "tighten" and r["source"] == "10.0.0.0/8")
        assert t["new"] and all(n["proto"] == t["proto"] and n["from"] == t["from"] for n in t["new"])
        assert t["addresses"] == 2 ** 24 and 0 < t["new_addresses"] < t["addresses"]
        assert t["cut_addresses"] == t["addresses"] - t["new_addresses"]
        gone = next(r for r in plan["rules"] if r["action"] == "remove")
        assert gone["new"] == [] and gone["new_addresses"] == 0 and gone["new_ports"] == 0
        assert all(r["new"] is None for r in plan["rules"] if r["action"] in ("keep", "open", "wait"))
        assert sum(g["cut"] for g in plan["groups"].values()) == sum(r["cut_addresses"] for r in plan["rules"])
    finally:
        ipintel.set_data_dir(old)


def test_proposing_the_plan_removes_each_old_rule_and_adds_its_new_ones(tmp_path):
    old = ipintel.DATA_DIR
    try:
        c = _demo_store(tmp_path)
        plan = c.verdicts(demo.ACCOUNT, REGION)
        one = next(r for r in plan["rules"] if r["action"] == "tighten")
        res = c.tighten({"account": demo.ACCOUNT, "region": REGION, "keys": [one["key"]]})
        assert res["id"] and res["rules"] == 1 and res["cut_addresses"] == one["cut_addresses"]
        st = sg_db.Store(tmp_path / "sg.db")
        try:
            req = st._request(res["id"])
        finally:
            st.close()
        assert "flow logs" in req["reason"]
        body = json.dumps(req["changes"])
        assert one["source"] in body and one["new"][0]["source"] in body
        whole = c.tighten({"account": demo.ACCOUNT, "region": REGION})
        assert whole["rules"] == sum(1 for r in plan["rules"] if r["action"] in sg_console.ACTIONABLE)
        with pytest.raises(sg_console.ConsoleError):
            c.tighten({"account": demo.ACCOUNT, "region": REGION, "keys": ["no|such|rule"]})
    finally:
        ipintel.set_data_dir(old)


def test_a_port_range_narrows_to_the_ports_seen():
    assert sg_console._port_ranges({"proto": "6", "from": 8000, "to": 8100}, [("6", 8080), ("6", 8081), ("6", 8443), ("17", 8090)]) == [["6", 8080, 8081]]
    assert sg_console._port_ranges({"proto": "6", "from": 0, "to": 65535}, [("6", 443), ("6", 30000)]) == [["6", 443, 443], ["6", 30000, 30000]]
    # a port from EPHEMERAL up (where replies fold) may be a service listening there: the whole high range is kept
    assert sg_console._port_ranges({"proto": "6", "from": 0, "to": 65535}, [("6", 443), ("6", 32768)]) == [["6", 443, 443], ["6", 32768, 65535]]
    assert sg_console._port_ranges({"proto": "6", "from": 0, "to": 40000}, [("6", 443), ("6", 32768)]) == [["6", 443, 443], ["6", 32768, 40000]]
    gaps = [("6", p) for p in range(1001, 1016, 2)]  # 8 ranges; the high range is a ninth, more than MAX_PORT_RANGES
    assert len(sg_console._port_ranges({"proto": "6", "from": 0, "to": 65535}, gaps)) == 8
    assert sg_console._port_ranges({"proto": "6", "from": 0, "to": 65535}, gaps + [("6", 32768)]) is None
    assert sg_console._port_ranges({"proto": "6", "from": 443, "to": 443}, [("6", 443)]) is None
    assert sg_console._port_ranges({"proto": "6", "from": 1, "to": 100}, []) is None
    # sg_review keeps PORTS_USED_KEPT pairs: a list that long may have lost ports past its cut, so it is not narrowed
    many = [("6", p) for p in range(1000, 1000 + sg_review.PORTS_USED_KEPT)]
    assert sg_console._port_ranges({"proto": "6", "from": 0, "to": 65535}, many[:-1]) == [["6", 1000, 1000 + sg_review.PORTS_USED_KEPT - 2]]
    assert sg_console._port_ranges({"proto": "6", "from": 0, "to": 65535}, many) is None


def test_a_report_answers_from_its_last_rows_while_an_account_is_being_read(tmp_path, monkeypatch):
    import os

    import sg_review

    read_at = {"1": time.time()}
    monkeypatch.setattr(sg_review, "cached_accounts", lambda: list(read_at))
    monkeypatch.setattr(sg_review, "stamps", lambda: dict(read_at))
    built = []
    monkeypatch.setattr(sg_review, "report_row", lambda kind, a, n, r: built.append(a) or {"v": len(built)})
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    assert c._reports("macro", "1m", {}) == {"1": {"v": 1}}
    read_at["1"] = 1  # read again long ago: past settling, so its row is out of date
    assert c._reports("macro", "1m", {}) == {"1": {"v": 1}}, "the last row, at once"
    c._report_gates[("refresh", "macro", "1m")][0].join(5)
    assert built == ["1", "1"], "rebuilt once, in the background"
    assert c._reports("macro", "1m", {}) == {"1": {"v": 2}}


def test_a_page_gets_the_rows_already_built_at_once_and_the_rest_are_built_in_the_background(tmp_path, monkeypatch):
    import threading

    import sg_review

    read_at = {"1": time.time() - 3600, "2": time.time() - 3600}
    monkeypatch.setattr(sg_review, "stamps", lambda: dict(read_at))
    gate, built = threading.Event(), []

    def slow(kind, a, n, r):
        gate.wait(5)
        built.append(a)
        return {"v": a}

    monkeypatch.setattr(sg_review, "report_row", lambda kind, a, n, r: {"v": a})
    monkeypatch.setattr(sg_console, "REPORTS_WAIT", False)
    monkeypatch.setattr(ipintel, "DATA_DIR", tmp_path / "data")  # its own report cache
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    c._reports("macro", "1m", {})  # both built
    read_at["3"] = time.time() - 3600  # a third account read since
    monkeypatch.setattr(sg_review, "report_row", slow)
    t = time.time()
    rows, building = c._reports_soon("macro", "1m", {})
    assert time.time() - t < 2, "answered without waiting for the build"
    assert rows == {"1": {"v": "1"}, "2": {"v": "2"}} and building == 1
    gate.set()
    c._report_gates[("soon", "macro", "1m")].join(5)
    assert built == ["3"], "only the missing account is built"
    assert c._reports_soon("macro", "1m", {}) == ({"1": {"v": "1"}, "2": {"v": "2"}, "3": {"v": "3"}}, 0)


def test_the_read_cost_estimate_is_rebuilt_hourly_as_unread_hours_build_up(tmp_path, monkeypatch):
    import sg_review

    read_at = {"1": time.time()}
    monkeypatch.setattr(sg_review, "cached_accounts", lambda: list(read_at))
    monkeypatch.setattr(sg_review, "stamps", lambda: dict(read_at))
    built = []
    monkeypatch.setattr(sg_review, "report_row", lambda kind, a, n, r: built.append(a) or {"v": len(built)})
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    assert c._reports("estimate", "all", {}) == {"1": {"v": 1}}
    assert c._reports("estimate", "all", {}) == {"1": {"v": 1}} and built == ["1"], "kept within the hour"
    real = time.time
    monkeypatch.setattr(sg_console.time, "time", lambda: real() + 2 * 3600)  # two hours on, the account not read again
    assert c._reports("estimate", "all", {}) == {"1": {"v": 1}}, "the last row, at once"
    c._report_gates[("refresh", "estimate", "all")][0].join(5)
    assert built == ["1", "1"], "rebuilt once, in the background"
    assert c._reports("estimate", "all", {}) == {"1": {"v": 2}}


def test_the_cost_of_a_read_is_estimated_for_every_look_back(tmp_path, monkeypatch):
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    rows = {"1": {"rate": 1e3, "spent": 2.5, "regions": 1, "cost": {"7": 10.0, "30": 40.0}, "bytes": {"7": 2e12, "30": 8e12}},
            "2": {"rate": None, "spent": 0.0, "regions": 1, "cost": {}, "bytes": {}},  # never read: priced after a first look
            "3": None}  # no flow logs read
    monkeypatch.setattr(c, "_reports", lambda kind, r, n: rows if kind == "estimate" else {})
    e = c.read_estimate()
    assert e["by_days"]["7"] == {"cost": 10.0, "accounts": 1, "bytes": 2e12}
    assert e["by_days"]["30"]["cost"] == 40.0 and e["unknown"] == 1 and e["spent"] == 2.5
    assert e["default_days"] == 7, "a week by default: 30 days across an OU can cost hundreds of dollars"


def test_an_unexpected_failure_is_explained_in_words_someone_can_act_on():
    from botocore.exceptions import ClientError, EndpointConnectionError

    def aws(code, msg="no"):
        return ClientError({"Error": {"Code": code, "Message": msg}}, "Op")

    assert "not allowed" in sg_console.plain_error(aws("AccessDenied", "not authorised for ce:GetCostAndUsage"))
    assert "wait a minute" in sg_console.plain_error(aws("ThrottlingException"))
    assert "sign in again" in sg_console.plain_error(aws("ExpiredToken"))
    assert "network or VPN" in sg_console.plain_error(EndpointConnectionError(endpoint_url="https://ce"))
    assert "console.log" in sg_console.plain_error(KeyError("x"))


def test_remediate_has_an_audit_of_every_rule_before_and_after_and_why():
    import pathlib

    page = pathlib.Path(__file__).resolve().parents[2].joinpath("assets", "sg_console.html").read_text(encoding="utf-8")
    assert 'id="xAudit"' in page and '<dialog id="auditDlg"' in page, "Explain beside Before and after opens the audit"
    for col in ("<th style=\"width:24%\">Before</th>", "<th style=\"width:24%\">After</th>", "<th>Why</th>"):
        assert col in page
    assert "function auditWhy" in page and "Download CSV" in page


def test_the_page_saves_the_narrowing_settings_on_their_own_route():
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    save = page[page.index("async function savePrefs("):][:200]
    assert 'api("/api/tighten/prefs", body)' in save


def test_explain_buttons_look_like_buttons():
    """A quiet (borderless) Explain reads as a label, not a button."""
    import pathlib
    import re
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    for tag in re.findall(r"<button[^>]*>Explain</button>", page):
        assert "quiet" not in tag, tag


def test_audit_exports_to_pdf_printing_only_the_audit():
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert 'id="auditPdf"' in page and ">Export to PDF</button>" in page
    assert "body.print-audit > *:not(#auditPrint) { display: none !important; }" in page
    assert '$("auditPdf").addEventListener("click", auditPdf)' in page


def test_remediate_can_propose_a_single_group():
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert 'data-xp="${esc(g.id)}"' in page and ">Propose this group</button>" in page
    assert "proposeFix(b, [b.dataset.xp], [])" in page


def test_change_request_has_a_cancel_button_at_the_top_for_its_proposer():
    """With 1,239 changes listed, a Withdraw button at the bottom of the card could not be found."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    head = page[page.index("proposed by ${who(r.proposer)}"):]
    head = head[:head.index("<ul>${changes}</ul>")]
    assert 'data-dec="cancel|${r.id}"' in head and ">Cancel request</button>" in head
    assert "Show all ${r.changes.length.toLocaleString(LOC)} changes" in page
    assert 'confirmInline(b, `Press again to cancel #${id}`)' in page


def test_approve_is_offered_by_person_and_cancel_by_principal(console):
    """alice proposes as Admin and opens the console in another permission set: she is the same person, so the page
    must not offer Approve (decide refuses it), and not Cancel either (only the proposing principal may cancel)."""
    import pathlib
    st = sg_db.Store(console["db"])
    with st:
        st.propose(ACCOUNT, REGION, "arn:aws:sts::111122223333:assumed-role/Admin/alice (laptop)", "r", "",
                   [(GID, "add", (sg_db.IN, "tcp", 22, 22, "10.1.0.0/16"), "")])
    st.close()
    c = sg_console.Console(str(console["db"]), targets=FakeTargets("arn:aws:sts::444455556666:assumed-role/ReadOnly/Alice"))
    (row,) = c.requests("pending")
    assert row["proposer_person"] == "alice" == c.state()["me_person"]
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert 'samePerson = r.proposer_person === S.me_person' in page and "(samePerson && S.approvals" in page
    assert '${r.status === "pending" && mine ? `<button class="btn danger sm"' in page  # Cancel stays per principal


def test_change_requests_page_switches_two_person_approval():
    import pathlib
    import sg_console
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert 'id="rTwo"' in page and 'api("/api/approvals", {on: e.target.checked})' in page
    assert "samePerson && S.approvals" in page  # with it off, the proposer gets Approve and Reject
    assert hasattr(sg_console.Console, "set_approvals")


def test_audit_trail_has_fixed_column_widths_and_folds_long_entries():
    """A 1,239-change request squeezed What into one word a line and pushed Where off the screen."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert '<table class="trail-t"><colgroup>' in page and ".trail-t { table-layout: fixed;" in page
    assert "more change(s)</summary>" in page and "groups in all</summary>" in page


def test_switching_account_never_leaves_the_last_accounts_summary_showing():
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    body = page[page.index("async function loadHero(a, read) {"):]
    body = body[:body.index("const HERO_ICON")]
    assert "box.dataset.acct !== a" in body and "Loading the account summary" in body
    assert "No account summary (spend and services) has been read" in body


def test_a_read_survives_a_console_restart(console, monkeypatch):
    """A restart (an upgrade, a reboot) dropped a running read: the account stayed at 1 day of flow logs."""
    import time as _time

    c = sg_console.Console(str(console["db"]), targets=console["targets"])
    monkeypatch.setattr(sg_console.Console, "_prepare", lambda self, job: None)  # no AWS here
    jid = c.read_start({"account": ACCOUNT, "days": 7, "regions": "all"})["id"]
    assert c._reads()[ACCOUNT]["confirmed"] is False
    job = c.jobs[jid]
    job["status"] = "confirm"
    c._job_extra[job["id"]] = {"sess": None, "tasks": [], "now": 0, "stop": threading.Event()}
    monkeypatch.setattr(sg_console.Console, "_run", lambda self, job, x, first=(0, 0): None)
    c.read_confirm({"id": job["id"]})
    assert c._reads()[ACCOUNT] == {**c._reads()[ACCOUNT], "days": 7, "confirmed": True}

    after = sg_console.Console(str(console["db"]), targets=console["targets"])  # the restart
    ran = []

    def prepare(self, job):
        job["status"] = "confirm"
        self._job_extra[job["id"]] = {"sess": None, "tasks": [1], "now": 0, "stop": threading.Event()}

    def run(self, job, x, first=(0, 0)):
        ran.append(job["account"])
        job["status"] = "done"
        self._read_settled(job)

    monkeypatch.setattr(sg_console.Console, "_prepare", prepare)
    monkeypatch.setattr(sg_console.Console, "_run", run)
    monkeypatch.setattr(sg_console.Console, "warm_reports", lambda self: None)
    monkeypatch.setattr(sg_console, "_keep_awake", lambda: None)
    _resume_on(after)
    (resumed,) = after.resume_reads()
    for _ in range(100):
        if ran:
            break
        _time.sleep(0.05)
    assert ran == [ACCOUNT] and "restarted" in resumed["lines"][0]
    for _ in range(100):
        if not after._reads():
            break
        _time.sleep(0.05)
    assert after._reads() == {}  # read in full: nothing left to carry on with


def test_an_unconfirmed_read_is_priced_again_after_a_restart_but_never_read_without_a_yes(console, monkeypatch):
    import time as _time

    c = sg_console.Console(str(console["db"]), targets=console["targets"])
    monkeypatch.setattr(sg_console.Console, "_prepare", lambda self, job: None)
    c.read_start({"account": ACCOUNT, "days": 7, "regions": "all"})
    after = sg_console.Console(str(console["db"]), targets=console["targets"])
    ran = []

    def prepare(self, job):
        job["status"] = "confirm"
        self._job_extra[job["id"]] = {"sess": None, "tasks": [1], "now": 0, "stop": threading.Event()}

    monkeypatch.setattr(sg_console.Console, "_prepare", prepare)
    monkeypatch.setattr(sg_console.Console, "_run", lambda self, job, x, first=(0, 0): ran.append(1))
    monkeypatch.setattr(sg_console.Console, "warm_reports", lambda self: None)
    monkeypatch.setattr(sg_console, "_keep_awake", lambda: None)
    _resume_on(after)
    (job,) = after.resume_reads()
    for _ in range(40):
        if job["status"] == "confirm":
            break
        _time.sleep(0.05)
    _time.sleep(0.2)
    assert job["status"] == "confirm" and not ran


def test_a_read_waiting_for_a_yes_says_so_on_the_disabled_button():
    """The greyed-out Re-read button read as broken while the read waited for confirmation."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert '"Waiting for your yes below"' in page and "Not read yet: press the button below to start." in page
    assert 'day${Math.round(a.days) === 1 ? "" : "s"} of flow logs' in page


def test_one_re_read_button_on_remediate():
    """The summary's own Read again sat beside Re-read this account, which reads the summary too."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    hero = page[page.index("function drawHero(p, refreshing) {"):]
    hero = hero[:hero.index("function exportFixPdf")]
    assert ">Read again</button>" not in hero and "Read again" not in hero


def test_every_button_has_a_border():
    """Borderless 'quiet' buttons (Stop, Cancel, Explain) read as plain text: every button is drawn as one."""
    import pathlib
    import re
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    for rule in re.findall(r"\.btn[^{]*\{[^}]*\}", page):
        assert "border-color: transparent" not in rule and "border: 0" not in rule and "border: none" not in rule, rule


def test_security_groups_does_not_repeat_remediate_and_shows_a_loader():
    """It had its own copy of the flow-log plan, built in the request, which hung the tab on a large account."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    body = page[page.index("async function loadGroups() {"):]
    body = body[:body.index("const PN = ")]
    assert "/api/verdicts" not in body and "loading(`Loading the security groups" in body
    assert "drawPlanOld" not in page


def test_security_groups_is_part_of_remediate_not_a_second_tab():
    """'security groups seems the same as remediate... why do we have 2 tabs?': one tab, the rules at its end."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    fix = page[page.index('id="tab-fix"'):]
    fix = fix[:fix.index("</section>")]
    assert 'id="fixRules"' in fix and 'id="groupList"' in fix and 'id="proposeBox"' in fix
    assert 'id="tab-groups"' not in page and 'data-tab="groups"' not in page
    assert page.count('id="modeNote"') == 1
    assert 'if (t === "groups")' in page or "show(\"groups\")" in page or 'show("groups")' in page


def test_buttons_are_never_the_colour_of_the_card():
    """'buttons should never be white on white': a plain button is filled with a tint, not the card surface."""
    import pathlib
    import re
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    for rule in re.findall(r"(?m)^\.btn(?:\.quiet|\.danger|\[disabled\][^{]*)?(?::hover)?\s*\{[^}]*\}", page):
        assert "background: var(--surface)" not in rule and "background: var(--surface-2)" not in rule, rule
    assert "--btn-bg: color-mix(in srgb, var(--accent)" in page


def test_the_read_waiting_for_a_yes_flashes_its_button_and_buttons_sit_clear_of_text():
    """'make the button flash' / 'sometimes gap is v small': the confirm button pulses and sits on its own row."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert 'class="btn sm primary pulse" data-rr="confirm"' in page and ".btn.pulse { animation: pulse" in page
    assert '<div class="acts"><button class="btn sm primary pulse" data-rr="confirm"' in page
    assert '<div class="acts"><button class="btn sm" data-rr="stop"' in page


def test_critical_rules_and_explicit_no_outside_traffic_are_shown():
    """Critical open-to-all rules come first; the evidence says outright when nothing came from outside."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert "T.urgent ?" in page and 'class="pill crit"' in page and "(b.urgent || 0) - (a.urgent || 0)" in page
    assert "No traffic from outside your network:" in page and 'const OUTSIDE = ["aws", "saas", "internet"]' in page
    assert "<b>none</b>" in page
    assert 'data-xcrit="${esc(g.id)}">Propose this group' in page, "the critical group is named and proposable"


def test_the_propose_bar_does_not_float_over_the_page():
    """A sticky bar sat on top of the asset tiles mid-page (and in the PDF)."""
    import pathlib
    import re
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    rule = re.search(r"\.fix-go \{[^}]*\}", page).group(0)
    assert "sticky" not in rule and "fixed" not in rule


def test_spawned_plan_and_report_processes_use_the_consoles_data_directory(tmp_path, monkeypatch):
    """A console run with --data-dir built its plans in fresh processes that read the default data directory."""
    import sg_console
    import sg_ipintel
    monkeypatch.setattr(sg_ipintel, "DATA_DIR", tmp_path)
    got = sg_console._child_data_dir()
    assert got["initializer"] is sg_console._child_init and got["initargs"] == (str(tmp_path), False)
    import pathlib
    src = pathlib.Path(sg_console.__file__).read_text(encoding="utf-8")
    assert src.count("**_child_data_dir(") == 4, "every process pool: plans, reports, whole-account reports and one-off builds"
    seen = []
    monkeypatch.setattr(sg_ipintel, "set_data_dir", seen.append)
    sg_console._child_init(str(tmp_path))
    assert seen == [str(tmp_path)]


def test_report_builds_are_throttled_and_one_kind_rebuilds_alone():
    """Eight workers, two builds at once, and a global version bump swapped a 32 GB Mac to a standstill."""
    import sg_console
    assert 1 <= sg_console.REPORT_PROCS <= 4 and sg_console.REPORT_GATE._value == 1
    assert sg_console._kind_version("refused") >= sg_console.REPORT_CACHE_VERSION  # one kind bumped alone
    assert sg_console._kind_version("seen") >= sg_console.REPORT_CACHE_VERSION


def test_the_audit_trail_shows_interfaces_that_came_or_went_not_undefined():
    """'assets-imported' entries listed '+ undefined undefined': their rows are interfaces, not rules."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    body = page[page.index('$("auditRows").innerHTML'):][:1500]
    assert "r.eni" in body and "r.instance" in body


def test_an_asset_request_says_which_rules_go_and_which_replace_them():
    """The pills read 'narrowed' on a rule that is dropped and 'to' on its replacement."""
    import pathlib
    page = (pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html").read_text(encoding="utf-8")
    assert ">not carried over</span> ${ruleLine(c)}" in page and ">in its place</span> ${ruleLine(c)}" in page


def test_the_console_page_script_parses():
    """A duplicate const (two features naming the same variable) stopped every button on the page."""
    import pathlib
    import shutil
    import subprocess

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    page = pathlib.Path(__file__).resolve().parents[2] / "assets" / "sg_console.html"
    js = ("const fs=require('fs');const h=fs.readFileSync(process.argv[1],'utf8');"
          "for (const m of h.matchAll(/<script[^>]*>([\\s\\S]*?)<\\/script>/g)) new Function(m[1]);")
    r = subprocess.run([node, "-e", js, str(page)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]


def _resume_on(c):
    st = c.store()
    try:
        with st:
            st.meta_set("resume_after_restart", True)
    finally:
        st.close()


def test_a_restart_carries_on_no_read_unless_asked_to(console, monkeypatch):
    c = sg_console.Console(str(console["db"]), targets=console["targets"])
    monkeypatch.setattr(sg_console.Console, "_prepare", lambda self, job: None)
    c.read_start({"account": ACCOUNT, "days": 7, "regions": "all"})
    after = sg_console.Console(str(console["db"]), targets=console["targets"])  # the restart (or the Mac's)
    assert after.resume_reads() == [], "a read carried on after the Mac restarted filled its memory again"
    assert after.resume_batch() is None and after.batch is None


def test_stop_everything_stops_every_read_and_holds_the_schedule(console, monkeypatch):
    c = sg_console.Console(str(console["db"]), targets=console["targets"])
    monkeypatch.setattr(sg_console.Console, "_prepare", lambda self, job: None)
    job = c.read_start({"account": ACCOUNT, "days": 7, "regions": "all"})
    stop = threading.Event()
    c.jobs[job["id"]]["status"] = "running"
    c._job_extra[job["id"]] = {"sess": None, "tasks": [1], "now": 0, "stop": stop}
    got = c.stop_all({})
    assert got["stopped"] == 1 and stop.is_set()
    assert c.schedule_tick(time.time()) == "", "the scheduled read does not start on its own after Stop everything"


def test_warming_loads_each_account_once_for_every_view(tmp_path, monkeypatch):
    loads = []
    read_at = {"1": time.time() - 3600, "2": time.time() - 3600}
    monkeypatch.setattr(sg_review, "stamps", lambda: dict(read_at))
    monkeypatch.setattr(sg_review, "load", lambda a, rows=True: loads.append(a) or {"account": a, "chunks": [], "regions": {}})
    monkeypatch.setattr(ipintel, "DATA_DIR", tmp_path / "data")
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    c._warm_round({}, views=(("estimate", "all"), ("flow", "all"), ("seen", "all")))
    assert sorted(loads) == ["1", "2"], "one load per account, not one per view"
    loads.clear()
    c._warm_round({}, views=(("estimate", "all"), ("flow", "all"), ("seen", "all")))
    assert loads == [], "rows kept until the account's read changes"


def test_an_account_being_read_keeps_its_reports_until_the_read_ends(tmp_path, monkeypatch):
    loads = []
    read_at = {"1": time.time() - 3600}
    monkeypatch.setattr(sg_review, "stamps", lambda: dict(read_at))
    monkeypatch.setattr(sg_review, "load", lambda a, rows=True: loads.append(a) or {"account": a, "chunks": [], "regions": {}})
    monkeypatch.setattr(ipintel, "DATA_DIR", tmp_path / "data")
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    views = (("flow", "all"), ("seen", "all"))
    c._warm_round({}, views=views)
    assert loads == ["1"]
    c.jobs[1] = {"id": 1, "account": "1", "status": "running"}
    read_at["1"] = time.time() - 900  # slices landed, settled long ago
    c._warm_round({}, views=views)
    c._reports_locked("flow", "all", {}, False)
    assert loads == ["1"], "not built again while its read is still writing slices"
    c.jobs[1]["status"] = "done"
    c._warm_round({}, views=views)
    assert loads == ["1", "1"], "built once the read ends"


def test_a_polled_report_is_made_again_only_when_what_it_shows_moved(tmp_path, monkeypatch):
    monkeypatch.setattr(sg_review, "stamps", lambda: {"1": 100.0})
    c = sg_console.Console(str(tmp_path / "sg.db"), targets=FakeTargets("x"))
    made = []
    make = lambda: made.append(1) or {"rows": len(made)}  # noqa: E731
    a, tag = c.report_answer("/api/refused", "24h", make)
    b, tag2 = c.report_answer("/api/refused", "24h", make)
    assert a == b and tag == tag2 and len(made) == 1, "the last answer, not made again"
    c._report_gen += 1  # rows written
    c.report_answer("/api/refused", "24h", make)
    assert len(made) == 2


def test_an_approved_scanner_accounts_internal_scans_are_info_not_critical():
    import sg_console
    row = {"internal": True, "src_account": "111122223333", "key": "internal-scan", "sev": "critical",
           "verdict": "Internal scan", "reason": "tried 26 ports"}
    got = sg_console._approve_scan(row, {"111122223333": {"note": "Qualys"}})
    assert got["sev"] == "info" and got["verdict"] == "Approved scanner" and got["approved_scanner"]
    assert "Qualys" in got["reason"] and got["was_sev"] == "critical"
    assert sg_console._approve_scan(row, {"999988887777": {}})["sev"] == "critical"
    shared = {**row, "src_account": "", "src_accounts": ["111122223333", "999988887777"]}
    assert sg_console._approve_scan(shared, {"111122223333": {}})["sev"] == "critical", "every account of a shared range"
    assert sg_console._approve_scan({**row, "internal": False}, {"111122223333": {}})["sev"] == "critical"


# ------------------------------------------------------------------- the console against the database
ACCOUNT, REGION = "111122223333", "eu-west-1"
ALICE = "arn:aws:sts::111122223333:assumed-role/Admin/alice"
WEB = "sg-0web000000000001"


class _NoAws:
    actor, account = ALICE, ACCOUNT

    def session(self, account):
        raise AssertionError("these tests do not reach AWS")


def _console(tmp_path, *perms, out=()):
    import sg_assets
    import sg_console
    import sg_db
    import sg_ipintel as ipintel

    ipintel.set_data_dir(tmp_path / "data")
    db = tmp_path / "sg.db"
    st = sg_db.Store(db)
    with st:
        st.import_region(ACCOUNT, REGION, {WEB: {"name": "web", "vpc": "vpc-1", "description": "web tier",
                                                 "rules": {**sg_db.rules_from_permissions(list(perms), sg_db.IN),
                                                           **sg_db.rules_from_permissions(list(out), sg_db.OUT)}}}, ALICE)  # fmt: skip
        sg_assets.observe_assets(st, ACCOUNT, REGION, [
            {"eni": "eni-web1", "instance": "i-web1", "asg": "", "kind": "interface", "vpc_id": "vpc-1",
             "ips": ["10.1.0.10"], "groups": [WEB], "description": ""}], ALICE)  # fmt: skip
        st.set_approvals(False, ALICE, "one person in these tests")
    st.close()
    return sg_console.Console(str(db), targets=_NoAws())


def _verdict(perm, **kw):
    import sg_remediate

    return sg_remediate.plan_rule({**sg_review._rule(perm), "region": REGION, "group": WEB, "source": "10.0.0.0/8",
                                   "status": "tighten", "suggest": ["10.1.0.0/24"], "here": 2, "days": 30, "flows": 12,
                                   "top": [{"src": "10.1.0.7"}, {"src": "10.30.0.9"}], **kw})  # fmt: skip


@pytest.fixture
def _data_dir():
    import sg_ipintel as ipintel

    old = ipintel.DATA_DIR
    yield
    ipintel.set_data_dir(old)


@pytest.mark.parametrize("perm", [
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
])  # fmt: skip
def test_the_apply_preview_finds_evidence_under_the_reviews_own_rule_spelling(tmp_path, monkeypatch, _data_dir, perm):
    con = _console(tmp_path, perm)
    v = _verdict(perm)
    monkeypatch.setattr(con, "verdicts", lambda a, r="": {"read": True, "days": 30, "rules": [v]})
    res = con.tighten({"account": ACCOUNT, "region": REGION, "keys": [v["key"]]})
    assert res["status"] == "approved"
    p = con.apply_preview({"account": ACCOUNT, "region": REGION})
    rm = next(c for c in p["changes"] if c["op"] == "remove")
    assert rm["evidence"]["lost"] == ["10.30.0.9"] and p["summary"]["at_risk"] == 1
    assert rm["flows"] == 12, "the apply order's flow-log hits are found too"


def _tightened(con, v):
    res = con.tighten({"account": ACCOUNT, "region": REGION, "keys": [v["key"]]})
    st = con.store()
    try:
        return sorted((c["op"], c["rule"]["from"], c["rule"]["to"], c["rule"]["source"])
                      for c in st._request(res["id"])["changes"])  # fmt: skip
    finally:
        st.close()


def test_tightening_an_icmp_type_0_rule_keeps_it_type_0(tmp_path, monkeypatch, _data_dir):
    perm = {"IpProtocol": "icmp", "FromPort": 0, "ToPort": -1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
    con = _console(tmp_path, perm)
    v = _verdict(perm)  # the review keys it 1|0|65535, as it keys every ICMP type
    monkeypatch.setattr(con, "verdicts", lambda a, r="": {"read": True, "days": 30, "rules": [v]})
    assert _tightened(con, v) == [("add", 0, -1, "10.1.0.0/24"), ("remove", 0, -1, "10.0.0.0/8")]


def _icmp(lo, cidr, proto="icmp", hi=-1):
    rng = {"Ipv6Ranges": [{"CidrIpv6": cidr}]} if ":" in cidr else {"IpRanges": [{"CidrIp": cidr}]}
    return {"IpProtocol": proto, "FromPort": lo, "ToPort": hi, **rng}


@pytest.mark.parametrize("proto, num, a, a_fit, b, b_fit", [
    ("icmp", "1", "10.0.0.0/8", "10.1.0.0/24", "172.16.0.0/12", "172.16.1.0/24"),
    ("icmpv6", "58", "2001:db8:a::/48", "2001:db8:a:1::/64", "2001:db8:b::/48", "2001:db8:b:1::/64"),
])  # fmt: skip
def test_each_icmp_rule_is_decided_by_what_the_group_holds_from_its_own_source(tmp_path, monkeypatch, _data_dir, proto,
                                                                              num, a, a_fit, b, b_fit):
    type0, every = _icmp(0, a, proto), _icmp(-1, b, proto)  # one group, both kinds, two sources
    con = _console(tmp_path, type0, every)
    vs = [_verdict(type0, source=a, suggest=[a_fit]), _verdict(every, source=b, suggest=[b_fit])]
    assert vs[0]["key"].split("|")[2:5] == vs[1]["key"].split("|")[2:5] == [num, "0", "65535"]  # the review cannot tell
    monkeypatch.setattr(con, "verdicts", lambda a, r="": {"read": True, "days": 30, "rules": vs})
    res = con.tighten({"account": ACCOUNT, "region": REGION})
    st = con.store()
    try:
        got = sorted((c["op"], c["rule"]["from"], c["rule"]["source"]) for c in st._request(res["id"])["changes"])
    finally:
        st.close()
    assert got == sorted([("add", -1, b_fit), ("add", 0, a_fit), ("remove", -1, b), ("remove", 0, a)])


@pytest.mark.parametrize("held", [
    [_icmp(0, "10.0.0.0/8"), _icmp(-1, "10.0.0.0/8")],  # both from the verdict's source
    [_icmp(-1, "172.16.0.0/12")],  # neither: the group changed since the review saw it
])  # fmt: skip
def test_an_icmp_rule_its_source_does_not_decide_is_not_guessed(tmp_path, monkeypatch, _data_dir, held):
    import sg_console

    con = _console(tmp_path, *held)
    v = _verdict(_icmp(0, "10.0.0.0/8"))
    monkeypatch.setattr(con, "verdicts", lambda a, r="": {"read": True, "days": 30, "rules": [v]})
    with pytest.raises(sg_console.ConsoleError, match=f"{WEB}: cannot tell whether icmp 0-65535 from 10.0.0.0/8"):
        con.tighten({"account": ACCOUNT, "region": REGION, "keys": [v["key"]]})
    st = con.store()
    try:
        assert st.requests() == []
    finally:
        st.close()


def test_an_icmp_rule_to_remove_is_decided_by_its_own_source(tmp_path, _data_dir):
    con = _console(tmp_path, _icmp(0, "10.0.0.0/8"), _icmp(-1, "172.16.0.0/12"))  # as the review page proposes it
    rule = {"direction": "in", "proto": "icmp", "from": 0, "to": 65535, "source": "10.0.0.0/8"}
    res = con.propose({"account": ACCOUNT, "region": REGION, "reason": "no longer pinged",
                       "changes": [{"group": WEB, "op": "remove", "rule": rule}]})
    st = con.store()
    try:
        (c,) = st._request(res["id"])["changes"]
    finally:
        st.close()
    assert (c["rule"]["from"], c["rule"]["to"]) == (0, -1)


def test_the_review_pages_propose_adds_follow_the_kind_their_removes_decide(tmp_path, _data_dir):
    con = _console(tmp_path, _icmp(0, "10.0.0.0/8"), _icmp(-1, "172.16.0.0/12"))  # both kinds, two sources
    spell = {"direction": "in", "proto": "1", "from": 0, "to": 65535}  # as the review page sends a fitted rule
    res = con.propose({"account": ACCOUNT, "region": REGION, "reason": "fitted by the review", "changes": [
        {"group": WEB, "op": "remove", "rule": {**spell, "source": "172.16.0.0/12"}},
        {"group": WEB, "op": "add", "rule": {**spell, "source": "172.16.1.0/24"}}]})  # fmt: skip
    st = con.store()
    try:
        got = sorted((c["op"], c["rule"]["from"], c["rule"]["to"]) for c in st._request(res["id"])["changes"])
    finally:
        st.close()
    assert got == [("add", -1, -1), ("remove", -1, -1)]


def test_an_icmp_rule_added_alone_is_decided_by_any_code_rules_of_its_direction_and_protocol(tmp_path, _data_dir):
    con = _console(tmp_path, _icmp(-1, "10.0.0.0/8"), _icmp(0, "172.16.0.0/12", hi=0), _icmp(0, "2001:db8::/32", "icmpv6"),
                   _icmp(8, "192.0.2.0/24"), out=[_icmp(0, "192.168.0.0/16")])  # fmt: skip
    rule = {"direction": "in", "proto": "icmp", "from": 0, "to": 65535, "source": "10.2.0.0/16"}
    res = con.propose({"account": ACCOUNT, "region": REGION, "reason": "ping from the new subnet",
                       "changes": [{"group": WEB, "op": "add", "rule": rule}]})
    st = con.store()
    try:
        (c,) = st._request(res["id"])["changes"]
    finally:
        st.close()
    assert (c["rule"]["from"], c["rule"]["to"]) == (-1, -1)


@pytest.mark.parametrize("perm", [
    {"IpProtocol": "icmpv6", "FromPort": 128, "ToPort": -1, "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}]},
    {"IpProtocol": "icmpv6", "FromPort": -1, "ToPort": -1, "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}]},
])  # fmt: skip
def test_tighten_spells_an_icmpv6_rule_as_the_database_holds_it(tmp_path, monkeypatch, _data_dir, perm):
    con = _console(tmp_path, perm)
    v = _verdict(perm, source="2001:db8::/32", suggest=["2001:db8:1::/48"])
    monkeypatch.setattr(con, "verdicts", lambda a, r="": {"read": True, "days": 30, "rules": [v]})
    lo = perm["FromPort"]
    assert _tightened(con, v) == [("add", lo, -1, "2001:db8:1::/48"), ("remove", lo, -1, "2001:db8::/32")]


@pytest.mark.parametrize("perm", [
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "udp", "FromPort": 1000, "ToPort": 2000, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "icmp", "FromPort": 8, "ToPort": -1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "50", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "icmpv6", "FromPort": 128, "ToPort": -1, "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}]},
    {"IpProtocol": "icmpv6", "FromPort": -1, "ToPort": -1, "Ipv6Ranges": [{"CidrIpv6": "2001:db8::/32"}]},
])  # fmt: skip
def test_hit_key_spells_a_database_rule_as_the_review_keys_it(perm):
    (rule,) = sg_db.rules_from_permissions([perm], sg_db.IN)
    src = rule[4]  # the review keys the rule by its own source
    assert f"{REGION}|{sg_db.hit_key(WEB, rule)}" == _verdict(perm, source=src)["key"]
