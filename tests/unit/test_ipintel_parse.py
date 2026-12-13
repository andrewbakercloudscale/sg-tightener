import ipaddress
import json

import pytest

import sg_ipintel


def _slow(cls, s):
    try:
        return int(cls(s))
    except ValueError:
        return None


def test_the_fast_ip_address_parser_agrees_with_ipaddress():
    v4 = ["10.0.0.1", "0.0.0.0", "255.255.255.255", "1.2.3", "01.2.3.4", "1.2.3.04", "256.1.1.1", "", "a.b.c.d", "10.0.0.0"]
    v6 = ["::", "::1", "2001:db8::1", "fe80::1%eth0", "::ffff:1.2.3.4", "2001:db8::g", "", "1:2:3:4:5:6:7:8"]
    for s in v4:
        assert sg_ipintel._v4(s) == _slow(ipaddress.IPv4Address, s), s
    for s in v6:
        assert sg_ipintel._v6(s) == _slow(ipaddress.IPv6Address, s), s


def test_one_failed_feed_keeps_that_providers_old_ranges(tmp_path, monkeypatch):
    import sg_ipintel as ipintel

    feeds = {url: name for name, url, _ in ipintel.SAAS_FEEDS} | {url: name for name, url in ipintel.THREAT_FEEDS}
    good = {"Okta": b'{"us": {"ip_ranges": ["198.51.100.0/24"]}}', "Fastly": b'{"addresses": ["203.0.113.0/24"]}',
            "Cloudflare": b"104.16.0.0/13\n", "Feodo Tracker botnet C2": b"162.243.103.246\n",
            "blocklist.de attacker": b"45.33.32.156\n", "GitHub": b'{"hooks": ["192.30.252.0/22"]}'}
    down: dict = {}

    def fake(url, timeout=30):
        name = feeds.get(url)
        if name in down:
            return down[name]()
        if name in good:
            return good[name]
        raise OSError("not in this test")

    def offline():
        raise OSError("down")

    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    monkeypatch.setattr(ipintel, "_get", fake)
    try:
        ipintel.refresh(force=True)
        down.update({"Okta": offline, "blocklist.de attacker": offline, "GitHub": offline,
                     "Fastly": lambda: b"[]"})  # an error page that parses to no ranges counts as failed
        ipintel.refresh(force=True)
        intel = ipintel.get()
        assert "Okta" in intel.label("198.51.100.7")["name"]
        assert "Fastly" in intel.label("203.0.113.7")["name"]
        assert "Cloudflare" in intel.label("104.16.0.1")["name"]
        assert intel.label("192.30.252.1")["name"] == "GitHub (hooks)"  # saved under "Name (detail)"
        assert intel.label("45.33.32.156")["group"] == "threat"
        assert intel.label("162.243.103.246")["group"] == "threat"
        rows = ipintel._read_json(ipintel._dir() / "saas.json")
        assert len(rows) == len(set(rows))
    finally:
        ipintel.set_data_dir(old)


def _feeds_stub(good: dict, down: set):
    import sg_ipintel as ipintel

    feeds = {url: name for name, url, _ in ipintel.SAAS_FEEDS} | {url: name for name, url in ipintel.THREAT_FEEDS}

    def fake(url, timeout=30):
        name = feeds.get(url)
        if name in good and name not in down:
            return good[name]
        raise OSError("down")
    return fake


def test_a_refresh_with_every_feed_down_writes_nothing(tmp_path, monkeypatch):
    import sg_ipintel as ipintel
    import sg_store

    down: set = set()
    good = {"Okta": b'{"us": {"ip_ranges": ["198.51.100.0/24"]}}', "blocklist.de attacker": b"45.33.32.156\n"}
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    monkeypatch.setattr(ipintel, "_get", _feeds_stub(good, down))
    try:
        assert {"saas", "threat"} <= set(ipintel.refresh(force=True))
        names = [ipintel._dir() / "saas.json", ipintel._dir() / "threat.json"]
        before = sg_store.stamps(names)
        down.update(good)
        assert ipintel.refresh(force=True) == {}  # nothing new, so nothing is written and the next run tries again
        assert sg_store.stamps(names) == before
    finally:
        ipintel.set_data_dir(old)


def test_a_failed_feed_keeps_its_place_in_the_feed_order(tmp_path, monkeypatch):
    import sg_ipintel as ipintel

    google = b'{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}'  # in both of Google's lists, as some real prefixes are
    good = {"Google Cloud (a customer's server)": google, "Google": google,
            "Feodo Tracker botnet C2": b"45.33.32.156\n", "blocklist.de attacker": b"45.33.32.156\n"}
    down: set = set()
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    monkeypatch.setattr(ipintel, "_get", _feeds_stub(good, down))
    try:
        for step in ("all up", "two down"):
            ipintel.refresh(force=True)
            assert ipintel.get().label("45.33.32.156")["name"] == "Feodo Tracker botnet C2", step
            assert ipintel.get().label("192.0.2.7")["name"] == "Google Cloud (a customer's server)", step
            down.update({"Feodo Tracker botnet C2", "Google Cloud (a customer's server)"})
    finally:
        ipintel.set_data_dir(old)


@pytest.mark.parametrize("name, v4, v6, kind", [
    ("Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json", "threat"),
    ("Cloudflare", "https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6", "saas"),
])
def test_a_range_the_answering_feed_dropped_is_not_kept(tmp_path, monkeypatch, name, v4, v6, kind):
    """A provider with an IPv4 and an IPv6 feed: when only the IPv6 one fails, its old IPv6 ranges are kept, but an
    IPv4 range the IPv4 feed no longer lists must not come back from the saved copy."""
    import sg_ipintel as ipintel

    def body(cidrs):
        return "".join((f'{{"cidr": "{c}"}}' if kind == "threat" else c) + "\n" for c in cidrs).encode()

    served = {v4: body(["45.33.32.0/24", "45.33.33.0/24"]), v6: body(["2600:3c00::/32"])}

    def fake(url, timeout=30):
        if url in served:
            return served[url]
        raise OSError("not in this test")

    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    monkeypatch.setattr(ipintel, "_get", fake)
    try:
        ipintel.refresh(force=True)
        assert ipintel.get().label("45.33.33.7")["name"] == name
        served[v4] = body(["45.33.32.0/24"])  # 45.33.33.0/24 taken off the IPv4 list
        del served[v6]  # and the IPv6 feed is down
        ipintel.refresh(force=True)
        intel = ipintel.get()
        assert intel.label("45.33.32.7")["name"] == name
        assert intel.label("2600:3c00::7")["name"] == name, "the failed IPv6 feed keeps its old ranges"
        assert (intel.label("45.33.33.7") or {}).get("name") != name, "a range the IPv4 feed dropped came back"
    finally:
        ipintel.set_data_dir(old)


def test_a_failed_feed_keeps_only_its_own_rows_not_those_of_a_name_it_prefixes(tmp_path, monkeypatch):
    """"Google" is a prefix of "Google Cloud (a customer's server)": a failed Google feed keeps Google's old rows,
    not Google Cloud's, so a range the answering Google Cloud feed dropped does not come back."""
    import sg_ipintel as ipintel

    def prefixes(*cidrs):
        return json.dumps({"prefixes": [{"ipv4Prefix": c} for c in cidrs]}).encode()

    cloud, goog = "Google Cloud (a customer's server)", "Google"
    good = {cloud: prefixes("192.0.2.0/24", "198.51.100.0/24"), goog: prefixes("203.0.113.0/24")}
    down: set = set()
    old = ipintel.DATA_DIR
    ipintel.set_data_dir(tmp_path)
    monkeypatch.setattr(ipintel, "_get", _feeds_stub(good, down))
    try:
        ipintel.refresh(force=True)
        assert ipintel.get().label("198.51.100.7")["name"] == cloud
        good[cloud] = prefixes("192.0.2.0/24")  # Google Cloud no longer lists 198.51.100.0/24
        down.add(goog)
        ipintel.refresh(force=True)
        intel = ipintel.get()
        assert intel.label("203.0.113.7")["name"] == goog, "the failed Google feed keeps its old ranges"
        assert (intel.label("198.51.100.7") or {}).get("name") != cloud, "Google Cloud's dropped range came back"
    finally:
        ipintel.set_data_dir(old)
