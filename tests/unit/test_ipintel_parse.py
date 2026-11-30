import ipaddress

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
            "blocklist.de attacker": b"45.33.32.156\n"}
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
        down.update({"Okta": offline, "blocklist.de attacker": offline,
                     "Fastly": lambda: b"[]"})  # an error page that parses to no ranges counts as failed
        ipintel.refresh(force=True)
        intel = ipintel.get()
        assert "Okta" in intel.label("198.51.100.7")["name"]
        assert "Fastly" in intel.label("203.0.113.7")["name"]
        assert "Cloudflare" in intel.label("104.16.0.1")["name"]
        assert intel.label("45.33.32.156")["group"] == "threat"
        assert intel.label("162.243.103.246")["group"] == "threat"
        rows = ipintel._read_json(ipintel._dir() / "saas.json")
        assert len(rows) == len(set(rows))
    finally:
        ipintel.set_data_dir(old)
