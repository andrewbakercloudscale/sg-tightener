"""An account's flow-log read runs in a process of its own, so the console keeps answering pages while many
accounts are read (24 reads in its own process held its interpreter lock, and a page took a minute)."""

import threading
import time

import boto3
import pytest

import sg_console
import sg_review

T = (int(time.time()) // 3600 - 48) * 3600  # two days ago: inside the 12 months kept


def _sess():
    return sg_review.SafeSession(boto3.Session(aws_access_key_id="AKIDTEST", aws_secret_access_key="x",
                                               aws_session_token="t", region_name="eu-west-1"))


def test_the_read_runs_in_its_own_process_and_saves_the_account():
    assert sg_console._frozen(_sess()) == ("AKIDTEST", "x", "t")
    got = sg_console.read_slices("111122223333", "Test", _sess(), [], 1, 1_800_000_000.0, threading.Event())
    assert got["done"] == 0 and got["bytes"] == 0
    doc = sg_review.load("111122223333")
    assert doc and doc["reads"] and doc["reads"][-1]["days"] == 1, "the read in the other process saved it"


def test_a_read_that_fails_in_its_process_fails_here():
    with pytest.raises(RuntimeError):
        sg_console.read_slices("111122224444", "Test", _sess(), [("eu-west-1",)], 1, 1_800_000_000.0, threading.Event())


def test_a_session_without_credentials_reads_here():
    class Fake:
        def get_credentials(self):
            return None

    assert sg_console._frozen(Fake()) is None
    assert sg_console._frozen(object()) is None


def test_a_read_adds_to_the_account_without_loading_or_losing_its_saved_rows():
    acct = "111122225555"
    doc = sg_review.new_doc(acct, "Test")
    doc["replies_folded"] = 1
    doc["chunks"].append({"r": "eu-west-1", "s": T, "e": T + 600, "st": "ok", "b": 5, "pub": [], "pc": False,
                          "rows": [["10.0.0.1", "10.0.0.2", "eni-1", 6, 443, "ACCEPT", 3]]})
    sg_review.save(doc)
    got = sg_review.load_for_read(acct)
    assert got["chunks"] and "rows" not in got["chunks"][0], "the saved rows stay in the database"
    got["chunks"].append({"r": "eu-west-1", "s": T + 600, "e": T + 1200, "st": "ok", "b": 5, "pub": [], "pc": False,
                          "rows": [["10.0.0.3", "10.0.0.2", "eni-1", 6, 22, "REJECT", 1]]})
    sg_review.save(got)
    rows = [r for c in sg_review.load(acct)["chunks"] for r in c["rows"]]
    assert len(rows) == 2, "the old slice's rows survive a save of a doc loaded without them"


def test_rows_still_to_fold_are_loaded():
    acct = "111122226666"
    doc = sg_review.new_doc(acct, "Test")
    doc.pop("replies_folded")  # saved before 5.24.0
    doc["chunks"].append({"r": "eu-west-1", "s": T, "e": T + 600, "st": "ok", "b": 5, "pub": [], "pc": False,
                          "rows": [["10.0.0.1", "10.0.0.2", "eni-1", 6, 443, "ACCEPT", 3]]})
    sg_review.save(doc)
    assert sg_review.load_for_read(acct)["chunks"][0]["rows"]


def test_a_read_process_keeps_only_unsaved_rows_in_memory():
    doc = {"chunks": [{"k": 1, "rows": [[1]], "pub": [], "rst": []}, {"rows": [[2]]}]}
    sg_review._shed_rows(doc)
    assert doc["chunks"] == [{"k": 1}, {"rows": [[2]]}], "saved rows dropped, unsaved kept for the next save"


def test_a_read_inside_the_console_drops_its_saved_rows_too(monkeypatch):
    seen = {}
    monkeypatch.setattr(sg_review, "run_read", lambda *a, **kw: seen.update(kw) or {"done": 0})  # a stand-in is run here
    sg_console.read_slices("111122228888", "Test", _sess(), [], 1, 1_800_000_000.0, threading.Event())
    assert seen == {"keep_rows": False}


def test_a_second_read_waits_while_the_mac_is_short_of_memory(monkeypatch):
    monkeypatch.setattr(sg_console, "_mem_free_pct", lambda: 10)
    monkeypatch.setattr(sg_console.HEAVY, "used", 1)  # a read (or a report build) running already
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    got = sg_console.read_slices("111122227777", "Test", _sess(), [], 1, 1_800_000_000.0, stop)
    assert got == {"done": 0, "bytes": 0, "secs": 0}, "it never started, and Stop ended the wait"


def test_reads_reports_and_plans_share_one_memory_budget(monkeypatch):
    h = sg_console._Heavy()
    monkeypatch.setattr(sg_console, "HEAVY_MAX", 3)
    monkeypatch.setattr(sg_console, "_mem_free_pct", lambda: 90)
    monkeypatch.setattr(sg_console, "_cpu_busy", lambda: False)
    assert h.take(2) == 2 and h.take(5) == 1, "a report pool is sized to the room left"
    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    assert h.take(1, stop) == 0, "full: waits, and Stop ends the wait"
    h.give(3)
    monkeypatch.setattr(sg_console, "_mem_free_pct", lambda: 5)
    assert h.take(2) == 2, "the first always goes, however short of memory"


def test_no_second_heavy_process_while_the_processors_are_busy(monkeypatch):
    h = sg_console._Heavy()
    monkeypatch.setattr(sg_console, "_mem_free_pct", lambda: 90)
    monkeypatch.setattr(sg_console, "_cpu_busy", lambda: True)
    assert h.take(1) == 1, "the first always goes"
    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    assert h.take(1, stop) == 0, "a second waits for the processors"
