"""Plans and manifests carry an integrity block; apply and revert refuse edited ones."""

import json
import logging

import pytest

from sg_tightener import SIGNING_KEY_ENV, _write_json, check_integrity, sign, verify


def _doc():
    return {"schema": "sg-tightener.manifest/v1", "region": "eu-west-1",
            "groups": [{"group_id": "sg-1", "revoked": [{"IpProtocol": "tcp", "FromPort": 22}]}]}


def _roundtrip(doc):
    return json.loads(json.dumps(doc, indent=2))


@pytest.fixture(autouse=True)
def _no_key(monkeypatch):
    monkeypatch.delenv(SIGNING_KEY_ENV, raising=False)


def test_signed_document_survives_a_json_round_trip():
    doc = _roundtrip(sign(_doc(), "arn:aws:iam::111:user/alice"))
    assert doc["integrity"]["by"] == "arn:aws:iam::111:user/alice"
    assert "hmac_sha256" not in doc["integrity"]
    assert verify(doc)[0] == "ok"


def test_any_edit_is_detected_and_refused_unless_allowed(caplog):
    doc = _roundtrip(sign(_doc()))
    doc["groups"][0]["group_id"] = "sg-2"
    assert verify(doc)[0] == "modified"
    with pytest.raises(SystemExit, match="allow-modified"):
        check_integrity(doc, "manifest", "m.json")
    with caplog.at_level(logging.WARNING):
        check_integrity(doc, "manifest", "m.json", allow_modified=True)
    assert "continuing" in caplog.text


def test_unsigned_files_from_older_versions_still_work(caplog):
    with caplog.at_level(logging.WARNING):
        check_integrity(_doc(), "plan", "p.json")
    assert "no integrity block" in caplog.text


def test_hmac_catches_a_recomputed_sha256(monkeypatch):
    monkeypatch.setenv(SIGNING_KEY_ENV, "s3cret")
    doc = _roundtrip(sign(_doc()))
    assert doc["integrity"]["hmac_sha256"] and verify(doc)[0] == "ok"
    # Someone edits the file and recomputes the plain hash, without the key.
    monkeypatch.delenv(SIGNING_KEY_ENV)
    doc["region"] = "us-east-1"
    sign(doc)
    doc["integrity"]["hmac_sha256"] = "0" * 64
    monkeypatch.setenv(SIGNING_KEY_ENV, "s3cret")
    status, msg = verify(doc)
    assert status == "modified" and SIGNING_KEY_ENV in msg


def test_signature_that_cannot_be_checked_is_a_warning_not_a_refusal(monkeypatch):
    monkeypatch.setenv(SIGNING_KEY_ENV, "s3cret")
    doc = _roundtrip(sign(_doc()))
    monkeypatch.delenv(SIGNING_KEY_ENV)
    assert verify(doc)[0] == "unverified"
    check_integrity(doc, "manifest", "m.json")  # no SystemExit
    monkeypatch.setenv(SIGNING_KEY_ENV, "other")
    assert verify(doc)[0] == "modified"


def test_a_write_that_fails_part_way_leaves_the_file_as_it_was(tmp_path):
    path = str(tmp_path / "manifest.json")
    _write_json(path, {"groups": ["first"]})
    with pytest.raises(TypeError):
        _write_json(path, {"groups": ["first", "second"], "not json": object()})
    assert json.load(open(path, encoding="utf-8")) == {"groups": ["first"]}


def test_a_write_cut_short_leaves_the_file_as_it_was(tmp_path, monkeypatch):
    import builtins

    path = str(tmp_path / "manifest.json")
    _write_json(path, {"groups": ["first"]})
    real = builtins.open

    class CutShort:
        def __init__(self, fh):
            self.fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.fh.close()

        def write(self, text):
            self.fh.write(text[:10])
            raise KeyboardInterrupt  # killed part way through writing

    monkeypatch.setattr(builtins, "open", lambda p, mode="r", **k: CutShort(real(p, mode, **k)) if "w" in mode else real(p, mode, **k))
    with pytest.raises(KeyboardInterrupt):
        _write_json(path, {"groups": ["first", "second"]})
    monkeypatch.undo()
    assert json.load(open(path, encoding="utf-8")) == {"groups": ["first"]}


def test_a_write_that_runs_out_of_room_leaves_the_file_as_it_was_and_nothing_beside_it(tmp_path, monkeypatch):
    import builtins

    path = str(tmp_path / "manifest.json")
    _write_json(path, {"groups": ["first"]})
    real = builtins.open

    class Full:
        def __init__(self, fh):
            self.fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.fh.close()

        def write(self, text):
            self.fh.write(text[:10])
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(builtins, "open", lambda p, mode="r", **k: Full(real(p, mode, **k)) if "w" in mode else real(p, mode, **k))
    with pytest.raises(OSError, match="No space left"):
        _write_json(path, {"groups": ["first", "second"]})
    monkeypatch.undo()
    assert json.load(open(path, encoding="utf-8")) == {"groups": ["first"]}
    assert [p.name for p in tmp_path.iterdir()] == ["manifest.json"]


def test_where_the_file_cannot_be_moved_into_place_it_is_still_written(tmp_path, monkeypatch):
    import os

    path = str(tmp_path / "manifest.json")
    _write_json(path, {"groups": ["first"]})

    def held_open_elsewhere(src, dst):
        raise PermissionError(5, "Access is denied", src)

    monkeypatch.setattr(os, "replace", held_open_elsewhere)
    _write_json(path, {"groups": ["first", "second"]})
    assert json.load(open(path, encoding="utf-8")) == {"groups": ["first", "second"]}
    assert [p.name for p in tmp_path.iterdir()] == ["manifest.json"]


def test_where_no_file_can_be_made_beside_it_the_file_is_still_written(tmp_path, monkeypatch):
    import builtins

    path = str(tmp_path / "manifest.json")
    real = builtins.open

    def no_new_file(p, mode="r", **k):
        if str(p).endswith(".tmp"):
            raise PermissionError(13, "Permission denied", p)
        return real(p, mode, **k)

    monkeypatch.setattr(builtins, "open", no_new_file)
    _write_json(path, {"groups": ["first"]})
    monkeypatch.undo()
    assert json.load(open(path, encoding="utf-8")) == {"groups": ["first"]}


def test_a_link_is_written_through_not_replaced_by_a_file(tmp_path):
    import os

    real, link = tmp_path / "kept" / "manifest.json", tmp_path / "manifest.json"
    real.parent.mkdir()
    real.write_text("{}")
    try:
        os.symlink(real, link)
    except OSError:
        pytest.skip("this account may not make links (Windows without developer mode)")
    _write_json(str(link), {"groups": ["first"]})
    assert link.is_symlink() and json.loads(real.read_text()) == {"groups": ["first"]}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["kept", "manifest.json"]


def test_a_file_beside_it_that_cannot_be_removed_does_not_hide_the_failure(tmp_path, monkeypatch):
    import os

    def stuck(p):
        raise PermissionError(13, "Permission denied", p)

    def killed(src, dst):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "remove", stuck)
    monkeypatch.setattr(os, "replace", killed)
    with pytest.raises(KeyboardInterrupt):  # what stopped the write, not the PermissionError from tidying up
        _write_json(str(tmp_path / "manifest.json"), {"groups": ["first"]})
