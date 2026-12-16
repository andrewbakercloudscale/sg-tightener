"""Logs Insights reads: every page of results up to 100,000 rows, and log groups in another account by ARN."""

import argparse
import json
import tracemalloc
from types import SimpleNamespace

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ProfileNotFound

import sg_review

START = 1_790_000_000 // 3600 * 3600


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
