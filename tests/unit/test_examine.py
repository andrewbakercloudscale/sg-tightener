"""Examine: only private addresses, and what nmap's XML says the host is."""

import subprocess

import pytest

import sg_examine

XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><hostnames><hostname name="gw1.corp.example"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.7" extrainfo="protocol 2.0"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx"/>
<script id="ssl-cert" output="Subject: commonName=proxy.corp.example&#10;Issuer: commonName=Corp CA"/></port>
<port protocol="tcp" portid="25"><state state="filtered"/><service name="smtp"/></port>
</ports></host><runstats><finished elapsed="12.5"/></runstats></nmaprun>"""


def test_only_private_addresses():
    assert sg_examine.check_ip("10.224.7.30") == "10.224.7.30"
    assert sg_examine.check_ip("100.64.3.4") == "100.64.3.4"
    for bad in ("8.8.8.8", "127.0.0.1", "nonsense", "169.254.1.1"):
        with pytest.raises(sg_examine.ExamineError):
            sg_examine.check_ip(bad)


def test_parse_names_services_and_os_hint():
    r = sg_examine.parse(XML)
    assert r["up"] and r["names"] == ["gw1.corp.example"] and r["elapsed"] == 12.5
    assert [p["port"] for p in r["ports"]] == [22, 443]
    g = " | ".join(r["guess"])
    assert "DNS name: gw1.corp.example" in g and "proxy.corp.example" in g and "RHEL / Rocky / Alma 9" in g


def test_proxy_answering_every_port_is_set_aside():
    wrapped = "".join(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="tcpwrapped"/></port>' for n in range(1000, 1030))
    r = sg_examine.parse(XML.replace("</ports>", wrapped + "</ports>"))
    assert r["intercepted"] == 30 and [p["port"] for p in r["ports"]] == [22, 443]
    assert "firewall or VPN proxy" in r["guess"][0]


def test_run_refuses_public_and_reports_nmap_failure():
    with pytest.raises(sg_examine.ExamineError):
        sg_examine.run("1.1.1.1", nmap="/bin/nmap")
    fail = lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "boom")  # noqa: E731
    with pytest.raises(sg_examine.ExamineError, match="boom"):
        sg_examine.run("10.0.0.1", nmap="/bin/nmap", proc=fail)
    ok = lambda *a, **k: subprocess.CompletedProcess(a, 0, XML, "")  # noqa: E731
    assert sg_examine.run("10.0.0.1", nmap="/bin/nmap", proc=ok)["ip"] == "10.0.0.1"
