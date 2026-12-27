"""Logs Insights reads: every page of results up to 100,000 rows, and log groups in another account by ARN."""

import argparse
import json
import signal
import time
import tracemalloc
from types import SimpleNamespace

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError, ProfileNotFound

import sg_review

DAY = 86400
START = int(time.time()) // 3600 * 3600 - 2 * DAY  # recent: a save drops slices over a year old


@pytest.fixture(autouse=True)
def _no_aws_env(monkeypatch, tmp_path):
    """The real botocore clients here pick up no profile, endpoint variant or config file from the machine (an old
    Logs model under ~/.aws/models still counts: it would stop the reads too)."""
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_USE_DUALSTACK_ENDPOINT", "AWS_USE_FIPS_ENDPOINT", "AWS_DATA_PATH"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))
ROW = [{"field": "src", "value": "10.0.0.5"}, {"field": "dst", "value": "10.0.1.1"},
       {"field": "eni", "value": "eni-1"}, {"field": "proto", "value": "6"}, {"field": "dport", "value": "443"},
       {"field": "action", "value": "ACCEPT"}, {"field": "flows", "value": "3"}]  # fmt: skip


class _PagedLogs:
    """Logs Insights as AWS answers: 10,000 rows a page of results, the next page behind ``nextToken``.
    ``detail_rows(span)`` is how many rows the detail query of a slice that long returns."""

    PAGE = 10_000

    def __init__(self, detail_rows=lambda span: 2):
        self.detail_rows = detail_rows
        self.starts, self.pages, self.described = [], [], []
        self.q = {}

    def start_query(self, **kw):
        qid = f"q{len(self.q)}"
        self.q[qid] = kw
        self.starts.append(kw)
        return {"queryId": qid}

    def describe_queries(self, **kw):
        self.described.append(kw)
        return {"queries": []}

    def get_query_results(self, queryId, nextToken=None):  # noqa: N803
        kw = self.q[queryId]
        span = kw["endTime"] + 1 - kw["startTime"]
        if "dport, f_action as action" in kw["queryString"]:
            rows = [[*ROW[:-1], {"field": "flows", "value": str(i)}] for i in range(self.detail_rows(span))]
        else:
            rows = []
        at = int(nextToken or 0)
        self.pages.append(nextToken)
        res = {"status": "Complete", "statistics": {"bytesScanned": 1000.0}, "results": rows[at:at + self.PAGE]}
        if at + self.PAGE < len(rows):
            res["nextToken"] = str(at + self.PAGE)
        return res


class _Body:
    def __init__(self, data):
        self.data = data

    def stream(self, **_):
        yield self.data


def _sdk_client(sim, region="eu-west-1"):
    """A real botocore Logs client whose requests ``sim`` answers, offline: the installed SDK's own parsing of
    each answer (nextToken above all: botocore before 1.42.96 drops it) is part of what is tested."""
    ops = {"StartQuery": "start_query", "GetQueryResults": "get_query_results", "DescribeQueries": "describe_queries"}

    def answer(request, **_):
        target = request.headers["X-Amz-Target"]
        op = (target.decode() if isinstance(target, bytes) else target).split(".")[-1]
        out = getattr(sim, ops[op])(**json.loads(request.body or b"{}"))
        return AWSResponse(request.url, 200, {"Content-Type": "application/x-amz-json-1.1"}, _Body(json.dumps(out).encode()))

    client = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y").client("logs", region_name=region)
    client.meta.events.register("before-send", answer)
    return client


def test_every_page_of_results_is_read_through_the_sdk():
    sim = _PagedLogs(lambda span: 25_000)
    q = sg_review.detail_query(None, [])
    rows, scanned, status = sg_review.run_query(_sdk_client(sim), ["g"], q, START, START + 3600)
    assert status == "Complete" and scanned == 1000
    assert len(rows) == 25_000, "the rows after the first page of 10,000 were dropped"
    assert [r["flows"] for r in rows] == [str(i) for i in range(25_000)], "pages out of order or repeated"
    assert sim.pages == [None, "10000", "20000"]


class _OldSdk(_PagedLogs):
    """A client from botocore before 1.42.96: GetQueryResults has no nextToken in its model."""

    meta = SimpleNamespace(service_model=SimpleNamespace(operation_model=lambda op: SimpleNamespace(
        output_shape=SimpleNamespace(members={"results": 0, "statistics": 0, "status": 0, "encryptionKey": 0}))))


@pytest.mark.parametrize("version, fix", [("1.42.95", "pip install -r requirements.txt"), ("1.44.12", "~/.aws/models")])
def test_an_sdk_that_cannot_page_fails_the_slice_and_asks_nothing(version, fix, monkeypatch):
    """Its first 10,000 rows of a full slice are under the limit, so they would be kept as the whole slice. An
    older botocore is upgraded; a current one has an older Logs model on its search path."""
    import botocore

    monkeypatch.setattr(botocore, "__version__", version)
    logs = _OldSdk(lambda span: 100_000)
    rows, scanned, status = sg_review.run_query(logs, ["g"], sg_review.detail_query(None, []), START, START + 3600)
    assert rows is None and "nextToken" in status and fix in status
    assert logs.starts == [], "a query was started (and billed) that could not be read whole"
    out = sg_review.read_chunk(logs, "eu-west-1", START, START + 3600, [{"format": None, "groups": ["g"]}], [])
    assert [c["st"] for c in out] == ["failed"] and fix in out[0]["err"]


def test_a_read_stopped_between_pages_is_not_kept_as_complete():
    logs = _PagedLogs(lambda span: 25_000)
    rows, _, status = sg_review.run_query(logs, ["g"], sg_review.detail_query(None, []), START, START + 3600,
                                          cancelled=lambda: len(logs.pages) >= 1)  # fmt: skip
    assert rows is None and status == "Cancelled"
    assert logs.pages == [None], "pages were read after the read was stopped"


class _StuckToken(_PagedLogs):
    def get_query_results(self, queryId, nextToken=None):
        assert len(self.pages) < 20, "the page loop does not stop on a token that never moves on"
        res = super().get_query_results(queryId, None)
        res["nextToken"] = "same"
        return res


def test_a_token_that_never_moves_on_stops_at_the_row_limit():
    logs = _StuckToken(lambda span: 10_000)
    rows, _, status = sg_review.run_query(logs, ["g"], sg_review.detail_query(None, []), START, START + 3600)
    assert status == "Complete" and len(rows) == 100_000 and len(logs.pages) == 10


def test_a_query_asks_for_up_to_100000_rows():
    logs = _PagedLogs()
    q = sg_review.detail_query(None, [])
    sg_review.run_query(logs, ["g"], q, START, START + 3600)
    assert logs.starts[0]["limit"] == 100_000
    for query in (q, sg_review.public_query(None, []), sg_review.egress_query(None, ["10.0.0.0/16"])):
        assert query.endswith("| limit 100000"), query


@pytest.mark.parametrize("rows, split", [(100_000, True), (99_999, False)])
def test_a_slice_that_fills_100000_rows_is_split_and_one_row_short_is_not(rows, split):
    logs = _PagedLogs(lambda span: rows if span > 1800 else 2)
    out = sg_review.read_chunk(logs, "eu-west-1", START, START + 3600, [{"format": None, "groups": ["g"]}], [])
    if split:
        assert sorted(c["e"] - c["s"] for c in out) == [1800, 1800], "a full slice was kept, cut, instead of split"
        assert all(c["st"] == "ok" for c in out)
    else:
        assert len(out) == 1 and out[0]["st"] == "ok", "a slice under the limit was split or marked cut"
        assert len(out[0]["rows"]) == 99_999


@pytest.mark.parametrize("group", ["vpc-flow", "arn:aws:logs:eu-west-1:111122223333:log-group:vpc-flow"])
def test_log_groups_are_queried_as_identifiers_by_name_or_arn(group):
    """StartQuery's logGroupIdentifiers takes a name as well as an ARN (one minute of one log group gave the same
    count both ways, 16 Dec 2026): one parameter for both routes."""
    logs = _PagedLogs()
    sg_review.run_query(logs, [group], sg_review.detail_query(None, []), START, START + 3600)
    assert logs.starts[0]["logGroupIdentifiers"] == [group] and "logGroupNames" not in logs.starts[0]


def test_a_running_query_on_another_accounts_group_is_not_looked_up_by_name():
    """DescribeQueries takes a log group name only (no ARN): its results are asked for instead, as when the
    role may not call DescribeQueries."""
    logs = _PagedLogs()
    assert not sg_review._still_running(logs, "q0", "arn:aws:logs:eu-west-1:111122223333:log-group:vpc-flow")
    assert logs.described == []
    sg_review._still_running(logs, "q0", "vpc-flow")
    assert logs.described == [{"logGroupName": "vpc-flow", "status": "Running", "maxResults": 100}]


class _Sess:
    def __init__(self, logs):
        self.logs, self.asked = logs, []

    def client(self, service, region_name=None, **_):
        self.asked.append((service, region_name))
        return self.logs


@pytest.mark.parametrize("region, partition", [("cn-north-1", "aws-cn"), ("us-iso-east-1", "aws-iso")])
def test_a_read_through_a_monitoring_account_queries_there_by_arn(region, partition):
    sim = _PagedLogs()
    own, monitoring = _Sess(_PagedLogs()), _Sess(_sdk_client(sim, region))
    doc = sg_review.new_doc("111122223333", "")
    qsets = [{"format": None, "groups": ["vpc-flow", "/aws/vpc/b"]}]
    tasks = [(region, START, START + 3600, qsets, [])]
    sg_review.run_read(own, doc, tasks, 1, START + 7200, logs_sess=monitoring)
    assert own.asked == [] and monitoring.asked == [("logs", region)]
    assert sim.starts[0]["logGroupIdentifiers"] == [
        f"arn:{partition}:logs:{region}:111122223333:log-group:vpc-flow",
        f"arn:{partition}:logs:{region}:111122223333:log-group:/aws/vpc/b",
    ]
    assert [c["st"] for c in doc["chunks"]] == ["ok"]
    assert qsets[0]["groups"] == ["vpc-flow", "/aws/vpc/b"], "the saved query sets keep the names"


def test_a_read_without_a_monitoring_account_queries_in_the_account_by_name():
    own = _Sess(_PagedLogs())
    doc = sg_review.new_doc("111122223333", "")
    tasks = [("eu-west-1", START, START + 3600, [{"format": None, "groups": ["vpc-flow"]}], [])]
    sg_review.run_read(own, doc, tasks, 1, START + 7200)
    assert own.asked == [("logs", "eu-west-1")] and own.logs.starts[0]["logGroupIdentifiers"] == ["vpc-flow"]


def test_a_slice_length_learned_under_10000_rows_is_learned_again():
    """At 10,000 rows a busy region was read in 5-minute (or 1-minute, 'whole') slices; at 100,000 those are
    ten times the queries needed, and a slice that short never fills the limit, so it would never grow back."""
    old = {"slice": 300}
    assert not sg_review._whole(old) and "slice" not in old
    old_whole = {"whole": 1}
    assert not sg_review._whole(old_whole) and "whole" not in old_whole

    # the next read learns the length again, at 100,000 rows, and keeps it
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"slice": 300}
    own = _Sess(_PagedLogs(lambda span: 100_000 if span > 1800 else 2))
    tasks = [("eu-west-1", START, START + 3600, [{"format": None, "groups": ["g"]}], [])]
    sg_review.run_read(own, doc, tasks, 1, START + 7200)
    entry = doc["regions"]["eu-west-1"]
    assert not sg_review._whole(entry) and entry.get("slice") == 1800, entry
    assert [(s["startTime"], s["endTime"] + 1 - s["startTime"]) for s in own.logs.starts] == [
        (START, 3600), (START + 1800, 1800), (START, 1800)], "read in the old 5-minute pieces, or not split at all"


@pytest.mark.parametrize("rows, cut", [(10_000, False), (50_000, True)])
def test_an_athena_slice_is_missing_refused_sources_only_at_athenas_own_cap(rows, cut, monkeypatch):
    """Athena returns up to 50,000 rows a slice (sg_athena.ROW_CAP), not Logs Insights' limit."""
    got = [{"src": "10.0.0.5", "dst": "10.0.1.1", "eni": "eni-1", "proto": "6", "dport": "443", "action": "ACCEPT",
            "flows": "3"}] * rows  # fmt: skip
    monkeypatch.setattr(sg_review, "_athena", lambda *a, **k: (got, 0, "Complete"))
    qsets = [{"format": None, "s3": "111122223333", "since": 0}]
    out = sg_review.read_chunk(None, "eu-west-1", START, START + 60, qsets, [])
    assert len(out) == 1 and out[0]["pc"] is cut


def test_rows_of_a_full_slice_are_not_held_while_its_halves_are_read(monkeypatch):
    """A busy day split down to fit read 100,000 rows at every level, and each level held its rows until its
    halves were read: several times the memory of one slice (about 90 MB of rows each)."""
    def query(logs, groups, q, s, e, **_):
        n = 20_000 if e - s > 1800 else 2  # "full" below, at a fifth of the real size
        return [{"src": f"10.0.{i // 256 % 256}.{i % 256}", "flows": str(i)} for i in range(n)], 0, "Complete"

    monkeypatch.setattr(sg_review, "ROWS", 20_000)
    monkeypatch.setattr(sg_review, "run_query", query)
    tracemalloc.start()
    try:
        query(None, [], "", 0, 3600)
        one = tracemalloc.get_traced_memory()[1]  # one full answer
        tracemalloc.reset_peak()
        sg_review.read_chunk(None, "eu-west-1", START, START + 4 * 3600, [{"format": None, "groups": ["g"]}], [])
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1.8 * one, f"peak {peak / one:.1f} times one full answer: rows kept down the split"


def test_the_monitoring_session_is_made_once_and_a_wrong_profile_stops_the_read_at_once(monkeypatch):
    args = argparse.Namespace(logs_profile=None)
    assert sg_review._logs_session(args) is None
    made = []
    with monkeypatch.context() as m:
        m.setattr(sg_review, "_session", lambda p: made.append(p) or object())
        args = argparse.Namespace(logs_profile="monitoring")
        assert sg_review._logs_session(args) is sg_review._logs_session(args) and made == ["monitoring"]

    monkeypatch.setattr(sg_review, "with_backoff", lambda *a, **k: pytest.fail("AWS asked before --logs-profile was checked"))
    args = argparse.Namespace(regions="eu-west-1", days=1, profile=None, logs_profile="no-such-profile", name=None,
                              egress=False, yes=True)  # fmt: skip
    with pytest.raises(ProfileNotFound):  # before the account is asked for (NoCredentialsError) or anything read
        sg_review.cmd_read(args)


def _waiting(monkeypatch):
    """The flow-log rows, outbound ones too, that wait in memory at each save of a read."""
    out, real = [], sg_review.save

    def save(doc):
        out.append(sum(len(c["rows"]) + len(c.get("egr", ())) for c in doc["chunks"] if "k" not in c))
        real(doc)

    monkeypatch.setattr(sg_review, "save", save)
    monkeypatch.setattr(sg_review, "WORKERS", 1)  # so that no other slice is waiting too
    return out


def _tasks(*spans, qset=None):
    """Slices of these lengths, one after the other."""
    at, out = START, []
    for span in spans:
        out.append(("eu-west-1", at, at + span, [qset or {"format": None, "groups": ["g"]}], []))
        at += span
    return out


@pytest.mark.parametrize("keep_rows", [False, True])
def test_a_busy_read_is_saved_by_its_rows_not_only_every_dozen_slices(keep_rows, monkeypatch):
    """Twelve slices of a busy VPC were 120,000 rows at 10,000 a slice. Read in full they are millions: held in
    memory until the twelfth, then written in one go while every worker waits for the lock."""
    waiting = _waiting(monkeypatch)
    monkeypatch.setattr(sg_review, "SAVE_ROWS", 5)
    doc = sg_review.new_doc("111122223333", "")
    sg_review.run_read(_Sess(_PagedLogs(lambda span: 3)), doc, _tasks(*[3600] * 8), 1, START + 9 * 3600, keep_rows=keep_rows)
    assert waiting == [6, 6, 6, 6, 0], "eight slices of 3 rows, saved once 5 or more wait, and once at the end"
    assert [len(c.get("rows", ())) for c in doc["chunks"]] == [3 * keep_rows] * 8, "saved rows dropped only when asked"


def test_a_long_slice_of_a_busy_region_is_saved_hour_by_hour(monkeypatch):
    """A week's read has six-hour slices, a longer one a day's: whole, a busy day is over 10 million rows."""
    waiting = _waiting(monkeypatch)
    monkeypatch.setattr(sg_review, "ROWS", 100)
    monkeypatch.setattr(sg_review, "SAVE_ROWS", 20)
    logs, doc, seen = _PagedLogs(lambda span: 100 if span > 1800 else 10), sg_review.new_doc("111122223333", ""), []
    state = sg_review.run_read(_Sess(logs), doc, _tasks(3600, 86400), 30, START + 2 * 86400, keep_rows=False,
                               progress=lambda done, total, *_: seen.append((done, total)))  # fmt: skip
    assert max(waiting) == 20 and sum(waiting) == 25 * 20, "more than an hour's rows waited for one save"
    assert len(logs.starts) == 1 + 25 * 2, "the hour that filled, then every half hour once"
    assert state["done"] == 2 and seen[-1] == (2, 2), "a day is still one slice of the progress"
    assert sorted((c["s"], c["e"]) for c in doc["chunks"]) == [
        (t, t + 1800) for t in range(START, START + 25 * 3600, 1800)]  # fmt: skip


def _read_again_until_the_sign_in_ends(monkeypatch, *old):
    """A busy region's six-hour slice, read again over ``old`` slices (start, end, state): its newest hour reads, then
    the sign-in runs out. The slices left, and how many rows waited at each save."""
    waiting = _waiting(monkeypatch)
    monkeypatch.setattr(sg_review, "ROWS", 100)
    monkeypatch.setattr(sg_review, "SAVE_ROWS", 20)

    class Logs(_PagedLogs):
        def start_query(self, **kw):
            if START + 3600 < kw["endTime"] + 1 <= START + 6 * 3600:
                raise ClientError({"Error": {"Code": "ExpiredTokenException", "Message": "x"}}, "StartQuery")
            return super().start_query(**kw)

    doc = sg_review.new_doc("111122223333", "")
    doc["chunks"] += [{"r": "eu-west-1", "s": s, "e": e, "st": st, "b": 1, "rows": [], "pub": [], "pc": False}
                      for s, e, st in old]  # fmt: skip
    logs = Logs(lambda span: 100 if span > 1800 else 10)
    sg_review.run_read(_Sess(logs), doc, _tasks(3600, 6 * 3600), 7, START + DAY)
    return [(c["s"], c["e"], c["st"]) for c in doc["chunks"]], waiting


@pytest.mark.parametrize("start, end", [(1, 7), (5.5, 6.5)], ids=["six-hours", "over-the-edge-of-an-hour"])
def test_an_older_cut_slice_does_not_go_with_the_first_hour_read_again(start, end, monkeypatch):
    """Read again hour by hour, it was dropped as the newest hour landed, and the rest of its hours were lost."""
    old = (START + int(start * 3600), START + int(end * 3600), "cut")
    assert old in _read_again_until_the_sign_in_ends(monkeypatch, old)[0]


def test_an_older_failed_slice_does_not_stop_the_reading_by_the_hour(monkeypatch):
    """It holds no rows to lose, and after a read that failed throughout every slice has one."""
    left, waiting = _read_again_until_the_sign_in_ends(monkeypatch, (START + 3600, START + 7 * 3600, "failed"))
    assert (START + 6 * 3600, START + 6 * 3600 + 1800, "ok") in left, "the hour that was read is lost with the rest"
    assert max(waiting) == 20


def test_a_region_too_busy_to_split_still_reads_a_long_slice_with_one_query(monkeypatch):
    """Where even a minute fills a query, each slice keeps its busiest rows: hour by hour is 24 times the queries."""
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    monkeypatch.setattr(sg_review, "ROWS", 100)
    logs, doc = _PagedLogs(lambda span: 100), sg_review.new_doc("111122223333", "")
    sg_review.run_read(_Sess(logs), doc, _tasks(3600, 86400), 30, START + 2 * 86400)
    assert [s["startTime"] for s in logs.starts].count(START + 3600) == 1 and logs.starts[-1]["endTime"] == START + 90000 - 1
    assert doc["chunks"][-1]["e"] - doc["chunks"][-1]["s"] == 86400


def test_a_quiet_read_is_saved_every_dozen_slices(monkeypatch):
    waiting = _waiting(monkeypatch)
    sg_review.run_read(_Sess(_PagedLogs()), sg_review.new_doc("111122223333", ""), _tasks(*[3600] * 13), 1, START + DAY)
    assert waiting == [24, 2], "two rows a slice: a save after twelve, and one at the end"


def test_outbound_rows_count_towards_a_save_and_are_dropped_after_it(monkeypatch):
    waiting = _waiting(monkeypatch)
    monkeypatch.setattr(sg_review, "SAVE_ROWS", 10)
    fmt = "${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${action} ${flow-direction}"

    class Logs(_PagedLogs):
        def get_query_results(self, queryId, nextToken=None):  # noqa: N803
            res = super().get_query_results(queryId, nextToken)
            outbound = self.q[queryId]["queryString"] == sg_review.egress_query(fmt, [])
            return {**res, "results": [ROW] * 12} if outbound else res

    doc = sg_review.new_doc("111122223333", "")
    doc["egress"] = True
    tasks = _tasks(3600, 3600, qset={"format": fmt, "groups": ["g"]})
    sg_review.run_read(_Sess(Logs()), doc, tasks, 1, START + 9 * 3600, keep_rows=False)
    assert len(waiting) == 3 and min(waiting[:2]) >= 12 and waiting[2] == 0, "outbound rows waited uncounted"
    assert [c["egr"] for c in doc["chunks"]] == [[], []], "kept in memory, or no longer marked as read"
    assert [len(c["egr"]) for c in sg_review.load("111122223333")["chunks"][-2:]] == [12, 12], "not saved"


OUT_FORMAT = "${interface-id} ${srcaddr} ${dstaddr} ${srcport} ${dstport} ${protocol} ${action} ${flow-direction}"


@pytest.mark.parametrize("s3, limit", [(False, 100), (True, 50)], ids=["Logs Insights", "Athena"])
@pytest.mark.parametrize("short, full", [(1, 0), (0, 1)])
def test_a_full_outbound_query_is_marked_and_changes_nothing_inbound(s3, limit, short, full, monkeypatch):
    """It was kept as a whole one: a destination past the limit looked unused."""
    monkeypatch.setattr(sg_review, "ROWS", 100)
    monkeypatch.setattr(sg_review, "_athena_cap", lambda: 50)
    row = {f["field"]: f["value"] for f in ROW}
    asked = []

    def query(*a, egress=False, **_):
        asked.append(a)
        outbound = egress or sg_review.egress_query(OUT_FORMAT, []) in a
        return [row] * (limit - short if outbound else 2), 0, "Complete"

    monkeypatch.setattr(sg_review, "_athena", query)
    monkeypatch.setattr(sg_review, "run_query", query)
    qset = {"format": OUT_FORMAT, **({"s3": "x", "since": 0} if s3 else {"groups": ["g"]})}
    (c,) = sg_review.read_chunk(None, "eu-west-1", START, START + DAY, [qset], [], egress=True, hint={})
    assert (c["st"], len(c["rows"]), len(c["egr"]), c["ecut"], len(asked)) == ("ok", 2, limit - short, full, 2)
    (c,) = sg_review.read_chunk(None, "eu-west-1", START, START + DAY, [qset], [], hint={})
    assert "ecut" not in c and "egr" not in c


def test_a_failed_slice_is_not_also_marked_as_full(monkeypatch):
    """None of it is kept, so what was missing is that it failed: the next read asks again."""
    monkeypatch.setattr(sg_review, "ROWS", 100)
    row = {f["field"]: f["value"] for f in ROW}
    answers = [([row] * 2, 0, "Complete"), ([row] * 100, 0, "Complete")]  # the first format's two queries, the outbound one full

    monkeypatch.setattr(sg_review, "run_query", lambda *a, **k: answers.pop(0) if answers else (None, 0, "Timeout"))
    qsets = [{"format": OUT_FORMAT, "groups": [g]} for g in ("g1", "g2")]
    (c,) = sg_review.read_chunk(None, "eu-west-1", START, START + DAY, qsets, [], egress=True, hint={})
    assert (c["st"], c["egr"], c["ecut"]) == ("failed", [], 0)


@pytest.mark.parametrize("sizes, marked", [((100, 3), 1), ((3, 100), 1), ((60, 60), 0)])
def test_one_full_outbound_query_of_several_marks_the_slice(sizes, marked, monkeypatch):
    """Each query (one per format, one per 50 log groups) has its own limit: any one can be full, their sum says nothing."""
    monkeypatch.setattr(sg_review, "ROWS", 100)
    row, left = {f["field"]: f["value"] for f in ROW}, list(sizes)

    def query(_logs, _groups, text, *_, **__):
        return [row] * (left.pop(0) if text == sg_review.egress_query(OUT_FORMAT, []) else 2), 0, "Complete"

    monkeypatch.setattr(sg_review, "run_query", query)
    qsets = [{"format": OUT_FORMAT, "groups": [g]} for g in ("g1", "g2")]
    (c,) = sg_review.read_chunk(None, "eu-west-1", START, START + DAY, qsets, [], egress=True, hint={})
    assert (left, len(c["egr"]), c["ecut"]) == ([], sum(sizes), marked)


@pytest.mark.parametrize("still", [0, 1], ids=["fits now", "still full"])
@pytest.mark.parametrize("rows, groups, again", [
    (9_999, 1, False), (10_000, 1, True), (50_000, 1, True), (100_000, 1, True), (100_001, 1, False),
    (9_999, 51, False), (10_123, 51, True)])  # 51 log groups are two queries: a full one and what the other gave
def test_a_full_outbound_slice_kept_before_is_marked_and_read_again_once(rows, groups, again, still, monkeypatch):
    """Nothing said so then: it is known by its size, exactly what Logs Insights or Athena could return, or for a
    slice of several queries at least that."""
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    doc = sg_review.new_doc("111122223333", "")
    doc["egress"] = True
    doc["regions"]["eu-west-1"] = {"query_sets": [{"format": OUT_FORMAT, "groups": [f"g{n}" for n in range(groups)]}]}
    out = [["10.0.0.5", "10.0.1.1", "eni-1", "6", 443, 1]] * rows
    slice_ = {"r": "eu-west-1", "s": START, "e": START + 3600, "st": "ok", "b": 0, "rows": [], "pub": [], "g50": 1, "q1": 1, "egr": out}
    doc["chunks"] = [dict(slice_)]
    sg_review.save(doc)
    for load in (sg_review.load, sg_review.load_for_read):
        doc = load("111122223333")
        (c,) = doc["chunks"]
        assert (c.get("ecut"), sg_review.read_again(doc, c)) == ((2, True) if again else (None, False))
    sg_review._shed_rows(doc)  # as a read does with the rows it has saved
    monkeypatch.setattr(sg_review, "read_chunk", lambda *a, **k: [{**slice_, "ecut": still}])  # the same rows
    sg_review.run_read(_Sess(None), doc, _tasks(3600), 1, START + 9 * 3600)
    doc = sg_review.load("111122223333")
    assert [c.get("ecut") for c in doc["chunks"]] == ([still] if again else [None, still])
    assert not any(sg_review.read_again(doc, c) for c in doc["chunks"])


@pytest.mark.parametrize("full, says", [(1, "in 1.0 of the 2.0 hours read the outbound query"), (0, "")])
def test_read_says_when_outbound_is_not_complete(full, says, monkeypatch, caplog):
    _aws(monkeypatch, _PagedLogs())
    now = START + DAY
    monkeypatch.setattr(sg_review.time, "time", lambda: now)
    monkeypatch.setattr(sg_review, "plan_read", lambda *a, **k: [])
    doc = sg_review.new_doc("111122223344", "x")
    doc["chunks"] = [{"r": "eu-west-1", "s": now - n * 3600, "e": now - (n - 1) * 3600, "st": "ok", "b": 0, "rows": [], "pub": [], "egr": [],
                      "ecut": int(full and n == 3)} for n in (3, 4)]
    monkeypatch.setattr(sg_review, "load_for_read", lambda account: doc)
    with caplog.at_level("INFO"):
        assert sg_review.cmd_read(READ) == 0
    assert ("OUTBOUND NOT COMPLETE" in caplog.text) is bool(says) and says in caplog.text
    assert "marked Incomplete" not in caplog.text, "inbound is whole"


def test_the_repeated_values_of_a_slice_are_held_once():
    """Rows repeat the same interfaces, addresses and ports: as separate strings a busy hour took 390 bytes a row."""
    logs = _sdk_client(_PagedLogs(lambda span: 1000))
    [c] = sg_review.read_chunk(logs, "eu-west-1", START, START + 3600, [{"format": None, "groups": ["g"]}], [])
    assert len(c["rows"]) == 1000 and c["rows"][999] == ["10.0.0.5", "10.0.1.1", "eni-1", "6", 443, "ACCEPT", 999]
    assert [len({id(r[i]) for r in c["rows"]}) for i in range(6)] == [1] * 6, "a copy of the same value in every row"


def test_the_read_command_holds_no_saved_rows(monkeypatch):
    """`read` never uses the rows it saved, now or in an earlier read: a day of a busy VPC is over 10 million."""
    logs, seen = _PagedLogs(), []

    class Aws(_Sess):
        def client(self, service, region_name=None, **_):
            return self.logs if service == "logs" else SimpleNamespace(
                get_caller_identity=lambda: {"Account": "111122223344"})  # fmt: skip

    def run_read(sess, doc, *a, **kw):
        seen.append([c for c in doc["chunks"] if "rows" in c])
        state = real(sess, doc, *a, **kw)
        seen.append(len(doc["chunks"]))
        seen.append([c for c in doc["chunks"] if "rows" in c])
        return state

    real, hour = sg_review.run_read, iter(range(2))
    monkeypatch.setattr(sg_review, "SAVE_ROWS", 1)
    monkeypatch.setattr(sg_review, "run_read", run_read)
    monkeypatch.setattr(sg_review, "_session", lambda p: Aws(logs))
    monkeypatch.setattr(sg_review, "plan_read", lambda *a: [
        ("eu-west-1", s := START + next(hour) * 3600, s + 3600, [{"format": None, "groups": ["g"]}], [])])  # fmt: skip
    args = argparse.Namespace(regions="eu-west-1", days=1, profile=None, logs_profile=None, name="x", egress=False, yes=True)
    assert sg_review.cmd_read(args) == sg_review.cmd_read(args) == 0
    assert seen == [[], 1, [], [], 2, []]
    assert [len(c["rows"]) for c in sg_review.load("111122223344")["chunks"]] == [2, 2], "the rows were not saved"


class _Refusing(_PagedLogs):
    """AWS refuses the first ``n`` queries, as it does for an account not linked to the monitoring account."""

    meta = SimpleNamespace(partition="aws")

    def __init__(self, n, code="AccessDeniedException"):
        super().__init__()
        self.n, self.code = n, code

    def start_query(self, **kw):
        self.n -= 1
        if self.n >= 0:
            raise ClientError({"Error": {"Code": self.code, "Message": "refused"}}, "StartQuery")
        return super().start_query(**kw)


def _aws(monkeypatch, logs):
    """Every session, the monitoring account's too, answers with ``logs``; two hours of one region and one of another wait to be read. Nothing is kept."""
    old = sg_review.new_doc("111122223344", "x")  # an earlier read left this in a region not asked for now
    old["chunks"] = [{"r": "us-east-1", "s": START, "e": START + 3600, "st": "failed", "b": 0, "rows": [], "pub": [],
                      "pc": False, "err": "AccessDeniedException: long ago", "at": 1}]  # fmt: skip
    monkeypatch.setattr(sg_review, "load_for_read", lambda account: old)
    monkeypatch.setattr(sg_review, "load", lambda account: old)
    monkeypatch.setattr(sg_review, "save", lambda doc: None)
    sess = SimpleNamespace(client=lambda service, **_: logs if service == "logs" else SimpleNamespace(
        get_caller_identity=lambda: {"Account": "111122223344"}))  # fmt: skip
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    monkeypatch.setattr(sg_review, "_session", lambda p: sess)
    tasks = _tasks(3600, 3600)
    monkeypatch.setattr(sg_review, "plan_read", lambda *a, **k: [*tasks, ("af-south-1", *tasks[0][1:])])
    return sess


READ = argparse.Namespace(regions="eu-west-1,af-south-1", days=1, profile=None, name="x", egress=False, yes=True)


@pytest.mark.parametrize("logs, profile, code, count, hint", [
    (_Refusing(99), "monitoring", 1, 0, True), (_Refusing(99), None, 1, 0, False),
    (_Refusing(99, "ResourceNotFoundException"), "monitoring", 1, 0, False),
    (_Refusing(1), "monitoring", 0, 2, False), (_Refusing(0), None, 0, 3, False)])  # fmt: skip
def test_read_counts_only_the_slices_that_worked_and_fails_when_none_did(monkeypatch, caplog, logs, profile, code, count, hint):
    """It said "read 3 of 3 slices", pointed to the report and exited 0 with every query refused."""
    _aws(monkeypatch, logs)
    with caplog.at_level("INFO"):
        assert sg_review.cmd_read(argparse.Namespace(**vars(READ), logs_profile=profile)) == code
    assert f"read {count} of 3 slices" in caplog.text
    assert ("no slice was read" in caplog.text) is (code == 1) and ("next: python" in caplog.text) is (code == 0)
    assert ("linked to the monitoring account" in caplog.text) is hint


@pytest.mark.parametrize("bad, failed", [({0}, 1), ({1}, 1), ({0, 1}, 1), (set(), 0)])
def test_a_slice_read_in_two_halves_counts_as_failed_when_either_half_did(monkeypatch, bad, failed):
    monkeypatch.setattr(sg_review, "save", lambda doc: None)
    monkeypatch.setattr(sg_review, "read_chunk", lambda logs, r, s, e, *a: [
        {"r": r, "s": s + i * 1800, "e": s + i * 1800 + 1800, "st": "failed" if i in bad else "ok", "b": 0, "rows": [],
         "pub": [], "pc": False, "err": ""} for i in (0, 1)])  # fmt: skip
    state = sg_review.run_read(_Sess(None), sg_review.new_doc("111122223344", ""), _tasks(3600), 1, START + DAY)
    assert (state["done"], state["failed"]) == (1, failed)


def test_a_read_stopped_after_a_refusal_says_it_was_stopped(monkeypatch):
    logs = _Refusing(99)
    refuse = logs.start_query
    logs.start_query = lambda **kw: signal.getsignal(signal.SIGINT)() or refuse(**kw)  # Ctrl-C, then the refusal
    _aws(monkeypatch, logs)
    assert sg_review.cmd_read(argparse.Namespace(**vars(READ), logs_profile=None)) == 130


@pytest.mark.parametrize("tasks, status, why", [(2, "not read", "AccessDenied"), (0, "no flow logs", "no flow log read in eu-west-1")])
def test_org_does_not_say_an_account_it_was_refused_has_no_flow_logs(monkeypatch, caplog, tmp_path, tasks, status, why):
    sess = _aws(monkeypatch, _Refusing(99))
    monkeypatch.setattr(sg_review, "plan_read", lambda *a, **k: _tasks(*[3600] * tasks))
    monkeypatch.setattr(sg_review, "org_accounts", lambda *a: [{"Id": "111122223344", "Name": "x"}])
    monkeypatch.setattr(sg_review, "_assume", lambda *a: sess)
    assert sg_review.main(["--data-dir", str(sg_review.sg_ipintel.DATA_DIR), "org", "--regions", "eu-west-1", "--logs-profile", "monitoring", "--offline", "--yes",
                           "--out-dir", str(tmp_path)]) == 2  # fmt: skip
    (row,) = json.loads((tmp_path / "org.json").read_text(encoding="utf-8"))["rows"]
    assert row["status"] == status and why in row["error"] and "long ago" not in row["error"]
    assert ("2 of 2 slices failed: AccessDenied" in caplog.text) is (tasks == 2)


def test_watch_does_not_count_a_refused_slice_as_read(monkeypatch):
    sess = _aws(monkeypatch, _Refusing(99))
    monkeypatch.setattr(sg_review, "plan_tail", lambda *a: [])
    monkeypatch.setattr(sg_review, "_read_cost", lambda *a: 0.0)
    assert sg_review.watch_once(sess, argparse.Namespace(regions="eu-west-1", name="", max_cost=1, logs_profile=None))["read"] == 0


@pytest.mark.parametrize("status, tries", [(408, 3), (429, 3), (400, 1)])
def test_a_reply_that_timed_out_is_asked_for_again(status, tries):
    """One 408 without a body on GetQueryResults lost a whole hour: botocore does not try it again either."""
    asked = []

    def reply():
        asked.append(1)
        if len(asked) < 3:
            raise ClientError({"Error": {"Code": str(status), "Message": ""}, "ResponseMetadata": {"HTTPStatusCode": status}}, "GetQueryResults")
        return "rows"

    try:
        assert sg_review.with_backoff(reply, sleep=lambda s: None) == "rows"
    except ClientError:
        assert status == 400
    assert len(asked) == tries


class _RefusesPiece(_PagedLogs):
    """An hour is read in four pieces; the one that starts at ``bad`` is refused while ``refuse`` is set."""

    def __init__(self, bad, code="InvalidParameterException"):
        super().__init__(lambda span: 100 if span > 900 else 10)
        self.bad, self.code, self.refuse = bad, code, True

    def start_query(self, **kw):
        if self.refuse and kw["startTime"] == self.bad and kw["endTime"] + 1 - kw["startTime"] == 900:
            raise ClientError({"Error": {"Code": self.code, "Message": "no"}}, "StartQuery")
        return super().start_query(**kw)


def _pieces(doc):
    return sorted((c["s"] - START, c["e"] - START, c["st"]) for c in doc["chunks"])


@pytest.mark.parametrize("bad", [0, 1800, 2700, 4500, 6300])  # the newer hour is split after full queries, the older straight away
def test_the_finished_pieces_of_an_hour_are_kept_when_one_fails(bad, monkeypatch):
    """They were thrown away with the one that failed, and billed again."""
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    monkeypatch.setattr(sg_review, "ROWS", 100)
    logs, doc = _RefusesPiece(START + bad), sg_review.new_doc("111122223333", "")
    state = sg_review.run_read(_Sess(logs), doc, _tasks(3600, 3600), 1, START + DAY)
    want = [(at, at + 900, "failed" if at == bad else "ok") for at in range(0, 7200, 900)]
    assert _pieces(doc) == want and (state["done"], state["failed"]) == (2, 1)
    logs.refuse, logs.starts = False, []
    (task,) = _tasks(900)
    sg_review.run_read(_Sess(logs), doc, [(task[0], START + bad, START + bad + 900, *task[3:])], 1, START + DAY)
    assert _pieces(doc) == [(a, b, "ok") for a, b, _st in want] and len(logs.starts) == 1


def _older(doc, start, end):
    doc["chunks"].append({"r": "eu-west-1", "s": START + start, "e": START + end, "st": "cut", "b": 1, "rows": [], "pub": [], "pc": False})


def test_an_older_cut_slice_stays_until_every_piece_of_it_is_read(monkeypatch):
    """Without it an hour has a hole, and a rule used only then goes from Incomplete to Unused. The pieces read are
    kept beside it, so that they are not billed again."""
    monkeypatch.setattr(sg_review, "ROWS", 100)
    logs, doc = _RefusesPiece(START + 900), sg_review.new_doc("111122223333", "")
    _older(doc, 0, 3600)
    sg_review.run_read(_Sess(logs), doc, _tasks(3600), 1, START + DAY)
    assert _pieces(doc) == [(0, 900, "ok"), (0, 3600, "cut"), (900, 1800, "failed"), (1800, 2700, "ok"), (2700, 3600, "ok")]
    logs.refuse, logs.starts = False, []
    (task,) = _tasks(900)
    sg_review.run_read(_Sess(logs), doc, [(task[0], START + 900, START + 1800, *task[3:])], 1, START + DAY)
    assert _pieces(doc) == [(at, at + 900, "ok") for at in range(0, 3600, 900)] and len(logs.starts) == 1


@pytest.mark.parametrize("held", ["cut", "ok", "plain"], ids=["cut", "missed log groups", "no outbound"])
@pytest.mark.parametrize("stop", [False, True], ids=["one hour fails", "stopped"])
def test_an_older_slice_read_again_in_several_tasks_stays_until_the_last(stop, held, monkeypatch):
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    logs, doc = _RefusesPiece(START + 3600), sg_review.new_doc("111122223333", "")
    logs.refuse = not stop
    _older(doc, 0, 3 * 3600)
    if held == "ok":
        doc["chunks"][0]["st"], doc["regions"]["eu-west-1"] = held, {"query_sets": [{"groups": [f"g{i}" for i in range(60)]}]}
    if held == "plain":
        doc["chunks"][0]["st"] = held = "ok"
        doc["egress"] = True
    elsewhere = {**doc["chunks"][0], "r": "us-east-1", "st": "ok"}  # the same hours of another region fill nothing here
    doc["chunks"].append(elsewhere)
    monkeypatch.setattr(sg_review, "read_chunk", lambda _logs, r, s, e, *a: [
        {"r": r, "s": s, "e": e, "st": "failed" if s == START + 3600 and logs.refuse else "ok", "b": 1, "rows": [], "pub": [], "pc": False, "g50": 1, "egr": []}])
    sg_review.run_read(_Sess(logs), doc, _tasks(3600, 3600, 3600), 1, START + DAY,
                       cancelled=lambda: stop and any("g50" in c for c in doc["chunks"]))
    doc["chunks"].remove(elsewhere)
    assert (0, 3600, "ok") in _pieces(doc), "nothing was read before the stop"
    assert (0, 3 * 3600, held) in _pieces(doc), "hours the older slice alone holds are lost"
    logs.refuse, left = False, [t for t in _tasks(3600, 3600, 3600) if (t[1] - START, t[2] - START, "ok") not in _pieces(doc)]
    sg_review.run_read(_Sess(logs), doc, left, 1, START + DAY)
    assert _pieces(doc) == [(at, at + 3600, "ok") for at in (0, 3600, 7200)]


def test_an_older_slice_stays_when_the_log_group_no_longer_holds_its_hours(monkeypatch):
    """Past the log group's retention the answer is empty: it took the only rows there are out of the read."""
    class Gone(_PagedLogs):
        def start_query(self, **kw):
            if kw["logGroupIdentifiers"] == ["another group"]:
                return super().start_query(**kw)
            raise ClientError({"Error": {"Code": "MalformedQueryException", "Message": "end date and time exceeds the log groups log retention settings"}}, "StartQuery")

    logs, doc = Gone(lambda span: 10), sg_review.new_doc("111122223333", "")
    _older(doc, 0, 3600)
    sg_review.run_read(_Sess(logs), doc, _tasks(3600), 1, START + DAY)
    assert _pieces(doc) == [(0, 3600, "cut"), (0, 3600, "ok")]
    empty = _PagedLogs(lambda span: 0)  # still held, and nothing in it: read again like any other
    empty.get_query_results = lambda queryId: {"status": "Complete", "statistics": {"bytesScanned": 0.0}, "results": []}
    ((region, s, e, qsets, vpcs),) = _tasks(3600)
    for held, queries, stays in ((empty, qsets, False), (logs, [*qsets, {"format": None, "groups": ["another group"]}], True)):
        doc = sg_review.new_doc("111122223333", "")
        _older(doc, 0, 3600)
        sg_review.run_read(_Sess(held), doc, [(region, s, e, queries, vpcs)], 1, START + DAY)
        assert _pieces(doc) == [(0, 3600, "cut")] * stays + [(0, 3600, "ok")], "what one of its log groups held is gone"


def test_a_failed_day_stays_failed_where_the_next_read_did_not_reach(monkeypatch):
    """Stopped after one hour of it, the whole day lost its mark, and a rule used only then went from Incomplete to Unused."""
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    logs, doc = _PagedLogs(lambda span: 3), sg_review.new_doc("111122223333", "")
    old = {"r": "eu-west-1", "s": START, "e": START + 4 * 3600, "st": "failed", "b": 2, "bw": 3, "rows": [], "pub": [], "pc": False, "err": "Timeout", "at": START, "n": 2}
    doc["chunks"] = [{**old}, {**old, "r": "us-east-1"}]
    sg_review.save(doc)
    task = _tasks(3600, 3600, 3600, 3600)[2]
    sg_review.run_read(_Sess(logs), doc, [task], 1, START + DAY)
    doc = sg_review.load("111122223333")
    mine = sorted((c for c in doc["chunks"] if c["r"] == "eu-west-1"), key=lambda c: c["s"])
    assert [((c["s"] - START) // 3600, (c["e"] - START) // 3600, c["st"]) for c in mine] == [(0, 2, "failed"), (2, 3, "ok"), (3, 4, "failed")]
    left = [c for c in mine if c["st"] == "failed"]
    assert all((c["err"], c["at"], c["n"]) == ("Timeout", START, 2) for c in left)
    assert sum(c["b"] + c.get("bw", 0) for c in left) == 0 and mine[1]["bw"] == 5, "what it scanned is counted once"
    assert [(c["s"], c["e"], c["b"]) for c in doc["chunks"] if c["r"] == "us-east-1"] == [(START, START + 4 * 3600, 2)]


def test_only_an_answer_past_the_logs_retention_says_that_nothing_was_read(monkeypatch):
    """S3 answers the same for a quiet hour and a deleted one: that is still an hour read."""
    ((region, s, e, qsets, vpcs),) = _tasks(3600)
    monkeypatch.setattr(sg_review, "_athena", lambda *a, **k: ([], 0, ""))
    monkeypatch.setattr(sg_review, "run_query", lambda _logs, groups, *a, **k: ([], 0, "" if groups == ["older"] else sg_review.GONE))
    young, older = qsets[0], {**qsets[0], "groups": ["older"]}  # one log group made after these hours, one that holds them
    for held, gone, want in (([{**young, "s3": "s3://logs"}], 2, [[s, e]]), ([young], 1, []), ([young, older], 3, [[s, e]]), ([older, young], 3, [[s, e]]),
                             ([young, young], 1, [])):
        chunks = sg_review.read_chunk(None, region, s, e, held, vpcs)
        assert chunks[0]["st"] == "ok" and chunks[0]["gone"] == gone and sg_review.held_spans(chunks, region) == want


def _plain_account(monkeypatch, logs, *hours):
    """An account read without outbound traffic, saved: slices of an hour that start so many hours after START."""
    account = "111122223355"
    snap = {"flow_logs": [{"dest": "cloud-watch-logs", "group": "g", "status": "ACTIVE", "format": sg_review.DEFAULT_FORMAT}]}
    monkeypatch.setattr(sg_review, "snapshot", lambda *_a: snap)
    monkeypatch.setattr(sg_review, "rule_history", lambda *_a: {"events": [], "whole_since": START, "read": True})
    monkeypatch.setattr(sg_review, "_session", lambda p: SimpleNamespace(client=lambda service, **_: logs if service == "logs" else
                                                                         SimpleNamespace(get_caller_identity=lambda: {"Account": account})))
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    doc = sg_review.new_doc(account, "x")
    doc["regions"]["eu-west-1"] = {"snapshot": snap, "query_sets": sg_review.query_sets(snap)}
    doc["chunks"] = [{"r": "eu-west-1", "s": s, "e": s + 3600, "st": "ok", "b": 7200, "q1": 1, "g50": 1, "pub": [], "pc": False,
                      "rows": [["10.0.0.5", "10.0.1.1", "eni-1", "6", 443, "ACCEPT", 3]]} for s in (START + h * 3600 for h in hours)]
    sg_review.save(doc)
    return account


@pytest.mark.parametrize("answer", ["no", "ctrl-c", "refused", "yes"])
def test_a_first_read_with_outbound_keeps_every_slice_until_it_is_read_again(answer, monkeypatch, caplog):
    """`read --egress --days 1` deleted all that was read before, back to a year, before it asked whether the cost is
    fine: a "no", or a read that failed, left the account with nothing."""
    now = START + 2 * DAY + 1800
    monkeypatch.setattr(sg_review.time, "time", lambda: now)
    logs = _Refusing(9999 if answer == "refused" else 0)
    lately, before = 40, -200  # in the day asked for, and over a week before it
    account = _plain_account(monkeypatch, logs, lately, before)

    def confirm(_prompt):
        if answer == "ctrl-c":
            raise KeyboardInterrupt
        return answer != "no"

    monkeypatch.setattr(sg_review, "_confirm", confirm)
    with caplog.at_level("INFO", logger=sg_review.LOG.name):
        try:
            assert sg_review.cmd_read(READ_EGRESS) == (answer != "yes")
        except KeyboardInterrupt:
            assert answer == "ctrl-c"
    doc = sg_review.load(account)
    plain = sorted(((c["s"] - START) // 3600, len(c["rows"])) for c in doc["chunks"] if c["st"] == "ok" and "egr" not in c)
    assert plain == ([(before, 1)] if answer == "yes" else [(before, 1), (lately, 1)])
    read = [c["s"] for c in doc["chunks"] if c["st"] == "ok" and "egr" in c]
    assert (START + lately * 3600 in read) is (answer == "yes")
    assert bool(doc.get("egress")) is (answer in ("refused", "yes")), "a later read costs more than was agreed to"
    assert "cost unknown" not in caplog.text, "measured by the slices already read"


READ_EGRESS = argparse.Namespace(regions="eu-west-1", days=1, profile=None, logs_profile=None, name="x", egress=True, yes=False)


def test_an_hour_another_read_took_without_outbound_meanwhile_is_not_held_twice(monkeypatch):
    """Outbound is not saved as on until its cost is accepted: a watch or console read in between still reads without it."""
    now = START + 2 * DAY + 1800
    monkeypatch.setattr(sg_review.time, "time", lambda: now)
    account = _plain_account(monkeypatch, _PagedLogs())

    def confirm(_prompt):
        doc = sg_review.load_for_read(account)
        tasks = sg_review.plan_read(None, doc, ["eu-west-1"], 1, now)
        sg_review.save(doc)
        sg_review.run_read(sg_review._session(None), doc, tasks, 1, now, keep_rows=False)
        return True

    monkeypatch.setattr(sg_review, "_confirm", confirm)
    assert sg_review.cmd_read(READ_EGRESS) == 0
    held = [c["s"] for c in sg_review.load(account)["chunks"]]
    assert len(held) == 2 * len(set(held)), "nothing was read meanwhile"
    assert sg_review.cmd_read(READ_EGRESS) == 0  # nothing left to read, and the hours are put right
    chunks = sg_review.load(account)["chunks"]
    assert sorted(c["s"] for c in chunks) == sorted(set(held)) and all("egr" in c for c in chunks)


def test_a_first_read_with_outbound_that_costs_nothing_turns_it_on(monkeypatch):
    account = _plain_account(monkeypatch, _PagedLogs())
    monkeypatch.setattr(sg_review, "plan_read", lambda *a: [])
    monkeypatch.setattr(sg_review, "_confirm", lambda _prompt: pytest.fail("asked about nothing"))
    assert sg_review.cmd_read(READ_EGRESS) == 0 and sg_review.load(account)["egress"] is True


WITH_DIR = sg_review.DEFAULT_FORMAT + " ${flow-direction}"


@pytest.mark.parametrize("fmts, vpcs, asked", [([None], ["10.0.0.0/16"], 1), ([None], [], 0), ([WITH_DIR], [], 1), ([None, WITH_DIR], [], 1)])
def test_an_hour_whose_outbound_cannot_be_asked_for_is_not_read_with_it(fmts, vpcs, asked):
    """Without a flow direction or the VPC ranges there is no outbound query: no rows then say nothing."""
    logs = _PagedLogs()
    (c,) = sg_review.read_chunk(logs, "eu-west-1", START, START + 3600, [{"format": f, "groups": ["g"]} for f in fmts], vpcs, egress=True)
    assert len(logs.starts) == len(fmts) + asked and c["egr"] == [], "without the key it is read again for ever"
    assert sg_review.has_outbound(c) is (asked == len(fmts)), "one format of two is not the whole region"
    assert not sg_review.has_outbound({**c, "gone": 1}), "past the log group's retention"


@pytest.mark.parametrize("egress", [False, True])
def test_watch_waits_before_it_asks_again_for_an_hour_that_failed(egress, monkeypatch):
    """With outbound on, the failed slice was dropped before watch looked when it failed: billed again on every run."""
    now = START + 2 * DAY + 1800
    logs = _RefusesPiece(START + 40 * 3600)  # one hour of the day watch reads
    ask = logs.start_query

    def start_query(**kw):
        if kw["startTime"] == logs.bad:
            logs.tries += 1
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "StartQuery")
        return ask(**kw)

    logs.start_query, logs.tries = start_query, 0
    account = _plain_account(monkeypatch, logs)
    doc = sg_review.load(account)
    doc["egress"] = egress
    sg_review.save(doc)
    args = argparse.Namespace(regions="eu-west-1", name="", max_cost=99, logs_profile=None, alerts="refused", min_severity="low", repeat=24,
                              slack="", email_to="", tail=False)
    tries = []
    for minutes in (0, 5, 10, 61):
        before = logs.tries
        sg_review.watch_once(sg_review._session(None), args, now + minutes * 60)
        tries.append(logs.tries - before)
    assert tries == [1, 0, 0, 1]


def test_an_hour_read_without_outbound_is_priced_as_if_read_with_it():
    now = START + DAY
    hour = {"r": "eu-west-1", "st": "ok", "b": 3600, "q1": 1, "g50": 1}
    doc = sg_review.new_doc("111122223333", "")
    doc["regions"]["eu-west-1"] = {"query_sets": [{"format": None, "groups": ["g"]}]}
    doc["chunks"] = [{**hour, "s": START + h * 3600, "e": START + h * 3600 + 3600} for h in range(20)]
    def cost():
        est = sg_review.estimate(doc, "111122223333", now=now)
        return est["rate"], est["ranges"][0]["missing_hours"]

    rate, missing = cost()
    assert rate == 1.0
    doc["egress"] = True
    asked = sum(e - s for s, e in sg_review.plan(now, 1)) / 3600
    assert cost() == (2.0, asked) and missing < asked, "none of it read with outbound"
    doc["chunks"][19].update(egr=[], b=14400)
    assert cost() == (pytest.approx((19 * 2 + 4) / 20), asked - 1), "that hour is known: not twice as much"
    doc["chunks"][19].update(st="failed", b=36)
    assert cost() == (2.0, asked), "one failure that scanned little made every hour look cheap"


def test_an_hour_two_slices_hold_counts_once():
    hours = [("eu-west-1", 0, 3), ("eu-west-1", 1, 2), ("eu-west-1", 2, 4), ("us-east-1", 0, 1)]
    assert sg_review._hours([{"r": r, "s": START + a * 3600, "e": START + b * 3600} for r, a, b in hours]) == 5.0
    assert sg_review._hours([{"r": "eu-west-1", "s": START, "e": START + 60}]) == 0.1 and sg_review._hours([]) == 0


def test_no_other_thread_sees_an_older_slice_beside_all_its_pieces(monkeypatch):
    """Saved like that by another thread's slice, and stopped before the next save, it would have stayed for good."""
    doc, seen = sg_review.new_doc("111122223333", ""), []
    _older(doc, 0, 3600)

    class Lock:
        def __enter__(self):
            pass

        def __exit__(self, *_):
            seen.append(_pieces(doc))

    monkeypatch.setattr(sg_review, "threading", argparse.Namespace(Lock=Lock))
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    monkeypatch.setattr(sg_review, "ROWS", 100)
    logs = _RefusesPiece(None)
    sg_review.run_read(_Sess(logs), doc, _tasks(3600), 1, START + DAY)
    assert _pieces(doc) == [(at, at + 900, "ok") for at in range(0, 3600, 900)]
    assert [(0, 3600, "cut")] in seen and not [p for p in seen if len(p) == 5]


@pytest.mark.parametrize("keep_rows", [True, False], ids=["rows kept", "rows dropped once saved"])
def test_a_day_read_by_the_hour_is_given_up_after_the_first_hour_throttled_to_the_end(keep_rows, monkeypatch):
    """Every hour of it was tried for as long."""
    monkeypatch.setattr(sg_review, "SAVE_ROWS", 0)
    monkeypatch.setattr(sg_review, "save", lambda doc: [c.setdefault("k", 1) for c in doc["chunks"]])
    monkeypatch.setattr(sg_review, "with_backoff", lambda fn, **_: fn())  # as after its last try
    monkeypatch.setattr(sg_review, "WORKERS", 1)
    monkeypatch.setattr(sg_review, "ROWS", 100)
    asked = []

    class Throttled(_PagedLogs):
        def start_query(self, **kw):
            if kw["startTime"] < START + 3600:  # the first hour fills a query: from there on a day is read by the hour
                return super().start_query(**kw)
            asked.append(kw)
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "StartQuery")

    logs, doc = Throttled(lambda span: 100 if span > 900 else 10), sg_review.new_doc("111122223333", "")
    doc["chunks"] = [{"r": "eu-west-1", "s": START + 3600, "e": START + 7200, "st": "failed", "b": 5, "n": 2, "rows": [], "pub": []}]
    state = sg_review.run_read(_Sess(logs), doc, _tasks(3600, DAY), 1, START + 2 * DAY, keep_rows=keep_rows)
    failed = [c for c in doc["chunks"] if c["st"] == "failed"]
    assert len(asked) == 1 and (state["done"], state["failed"]) == (2, 1)
    assert sum(c["e"] - c["s"] for c in failed) == DAY and min(c["s"] for c in failed) == START + 3600
    assert all(c["err"].startswith("ThrottlingException") and c["at"] and not c["b"] for c in failed)
    assert [(c["n"], c["bw"]) for c in failed if c["s"] == START + 3600] == [(3, 5)], "the earlier try still counts"


def test_a_finished_piece_beside_an_older_cut_slice_is_kept(monkeypatch):
    """An older slice of one hour made every read throw away, and bill again, the hours next to it."""
    monkeypatch.setattr(sg_review, "ROWS", 100)
    logs, doc = _RefusesPiece(START + 2 * 3600), sg_review.new_doc("111122223333", "")
    _older(doc, 0, 3600)
    sg_review.run_read(_Sess(logs), doc, _tasks(3 * 3600), 1, START + DAY)
    left = _pieces(doc)
    assert (0, 3600, "cut") not in left and [p for p in left if p[2] != "ok"] == [(7200, 8100, "failed")] and len(left) == 12


@pytest.mark.parametrize("code, asked", [("ThrottlingException", 1), ("InvalidParameterException", 4)])
def test_the_pieces_left_are_not_asked_for_once_one_was_throttled_to_the_end(code, asked, monkeypatch):
    """Each would be tried for minutes too: an hour read by the minute took an hour to fail."""
    monkeypatch.setattr(sg_review, "with_backoff", lambda fn, **_: fn())  # as after its last try
    logs, starts = _RefusesPiece(START + 2700, code), []
    start = logs.start_query
    logs.start_query = lambda **kw: starts.append(kw["startTime"] - START) or start(**kw)
    doc, hint = sg_review.new_doc("111122223333", ""), {"_whole": set(), "eu-west-1": 1800}
    out = sg_review.read_chunk(logs, "eu-west-1", START, START + 3600, [{"format": None, "groups": ["g"]}], [], hint=hint)
    assert len(starts) == asked and doc["chunks"] == []
    assert sum(c["e"] - c["s"] for c in out) == 3600 and {c["st"] for c in out if c["s"] < START + 2700} == ({"failed"} if asked == 1 else {"ok"})
    assert all(c["err"].startswith(code) and not c["b"] for c in out if c["st"] == "failed")


@pytest.mark.parametrize("rows, says", [(100, "3.0 of the 3.0 hours"), (2, "")])
def test_read_says_how_many_hours_were_cut(rows, says, monkeypatch, caplog):
    """Where even a minute overflows, it ended like a read of everything."""
    monkeypatch.setattr(sg_review, "ROWS", 100)
    _aws(monkeypatch, _PagedLogs(lambda span: rows))
    args = argparse.Namespace(**{**vars(READ), "days": 7}, logs_profile=None)
    with caplog.at_level("INFO"):
        assert sg_review.cmd_read(args) == 0
        assert ("NOT COMPLETE" in caplog.text) is bool(says) and says in caplog.text
        caplog.clear()
        monkeypatch.setattr(sg_review, "plan_read", lambda *a, **k: [])
        assert sg_review.cmd_read(args) == 0  # nothing left to read, but what is there is still cut
        assert "nothing to read" in caplog.text and ("NOT COMPLETE" in caplog.text) is bool(says)
        caplog.clear()
        assert sg_review.cmd_read(argparse.Namespace(**{**vars(args), "regions": "us-east-1"})) == 0
        assert "NOT COMPLETE" not in caplog.text, "another region's hours"
        assert sg_review.cmd_read(argparse.Namespace(**{**vars(args), "days": 1})) == 0
    assert "NOT COMPLETE" not in caplog.text, "two days old, and the last day was asked for"


@pytest.mark.parametrize("cut, says", [("all", "29.0 of the 29.0 hours"), ("oldest", "1.0 of the 29.0 hours")])
def test_read_counts_every_hour_it_asked_for(cut, says, monkeypatch, caplog):
    """`--days 1` starts at the six-hour boundary before a day ago. The hours before that day were left out: with 29 cut
    it said 24, and with only the oldest cut it said nothing."""
    _aws(monkeypatch, _PagedLogs(lambda span: 2))
    now = START // DAY * DAY + DAY + 5 * 3600 + sg_review.LAG  # the last full hour ends at 05:00 UTC
    monkeypatch.setattr(sg_review.time, "time", lambda: now)
    slices = sg_review.plan(now, 1)
    doc = sg_review.new_doc("111122223344", "x")
    doc["chunks"] = [{"r": "eu-west-1", "s": s, "e": e, "st": "cut" if cut == "all" or (s, e) == slices[-1] else "ok", "b": 0, "rows": [], "pub": []} for s, e in slices]
    monkeypatch.setattr(sg_review, "load_for_read", lambda account: doc)
    monkeypatch.setattr(sg_review, "plan_read", lambda *a, **k: [])
    with caplog.at_level("INFO"):
        assert sg_review.cmd_read(READ) == 0
    assert says in caplog.text
