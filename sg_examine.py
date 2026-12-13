"""Examine: what a private address is, asked of the host itself with nmap from this computer.

Only private addresses (RFC 1918, 100.64.0.0/10, IPv6 unique-local): ours to look at, never someone else's on the
internet. A light, polite look: a TCP connect scan of the 200 most common ports (no root, no raw packets, no OS
fingerprinting), service versions, and nmap's safe identification scripts: the TLS certificate's names, the web
page's title, the SSH host key, and the Windows name RDP and SMB give out. Reverse DNS through this computer's own
resolver. It runs where this console runs, so it sees only what this computer can reach (a VPN, Direct Connect).
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import xml.etree.ElementTree as ET

TOP_PORTS = 100
TIMEOUT = 300  # seconds before nmap is stopped (no --host-timeout: nmap drops everything a timed-out host found)
SCRIPTS = "ssl-cert,http-title,http-server-header,ssh-hostkey,rdp-ntlm-info,smb-os-discovery,nbstat"
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


# the OpenSSH each Linux release ships: a strong hint at the operating system without OS fingerprinting (root)
SSH_OS = (("7.4", "RHEL / CentOS / Amazon Linux 2 (7 family)"), ("8.0", "RHEL / Rocky / Alma 8"),
          ("8.7", "RHEL / Rocky / Alma 9"), ("8.2p1 Ubuntu", "Ubuntu 20.04"), ("8.9p1 Ubuntu", "Ubuntu 22.04"),
          ("9.6p1 Ubuntu", "Ubuntu 24.04"), ("8.4p1 Debian", "Debian 11"), ("9.2p1 Debian", "Debian 12"))  # fmt: skip


class ExamineError(ValueError):
    pass


def nmap_path() -> str | None:
    return shutil.which("nmap") or next((p for p in ("/opt/homebrew/bin/nmap", "/usr/local/bin/nmap") if os.path.exists(p)), None)


def check_ip(ip: str) -> str:
    """The address, if it is a single private one; else ExamineError."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise ExamineError("not an IP address")
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        raise ExamineError("not a host address")
    if not (a.is_private or a in _CGNAT):
        raise ExamineError("only private addresses are examined: a public one belongs to someone else")
    return str(a)


def command(nmap: str, ip: str) -> list[str]:
    cmd = [nmap, "-Pn", "-sT", "-sV", "--version-light", "--top-ports", str(TOP_PORTS), "-T4", "--max-retries", "1",
           "--max-rtt-timeout", "1500ms", "--script-timeout", "25s", "--system-dns", "-R", "--script", SCRIPTS, "-oX", "-", ip]  # fmt: skip
    if ":" in ip:
        cmd.insert(1, "-6")
    return cmd


def parse(xml: str) -> dict:
    """What nmap found: names, open ports and their services, the identifying script output, and a best guess."""
    root = ET.fromstring(xml)
    host = root.find("host")
    out = {"up": False, "names": [], "ports": [], "scripts": [], "guess": [], "elapsed": None}
    fin = root.find("runstats/finished")
    if fin is not None:
        out["elapsed"] = float(fin.get("elapsed") or 0)
    if host is None:
        return out
    st = host.find("status")
    out["up"] = st is not None and st.get("state") == "up"
    out["names"] = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
    for p in host.findall("ports/port"):
        state = (p.find("state").get("state") if p.find("state") is not None else "")
        if state != "open":
            continue
        s = p.find("service")
        svc = {k: (s.get(k) if s is not None else "") or "" for k in ("name", "product", "version", "extrainfo", "ostype", "tunnel")}
        row = {"port": int(p.get("portid")), "proto": p.get("protocol"), **svc, "scripts": []}
        for sc in p.findall("script"):
            row["scripts"].append({"id": sc.get("id"), "output": (sc.get("output") or "").strip()[:1200]})
        out["ports"].append(row)
    # every port "open" with no service (tcpwrapped) is a firewall or VPN proxy on the path answering for the host,
    # not the host: only the ports where a real service answered are kept
    wrapped = [p for p in out["ports"] if p["name"] == "tcpwrapped" and not p["product"]]
    if len(wrapped) >= 10 and len(wrapped) >= 0.6 * len(out["ports"]):
        out["intercepted"] = len(wrapped)
        out["ports"] = [p for p in out["ports"] if p not in wrapped]
    for sc in host.findall("hostscript/script"):
        out["scripts"].append({"id": sc.get("id"), "output": (sc.get("output") or "").strip()[:1200]})
    out["guess"] = guess(out)
    return out


def guess(r: dict) -> list[str]:
    """Plain lines that say what the host is: its names, the certificate's subject, products, page titles."""
    g, seen = [], set()

    def add(s):
        s = " ".join(str(s).split())
        if s and s not in seen:
            seen.add(s)
            g.append(s)

    if r.get("intercepted"):
        add(f"{r['intercepted']} ports answered with no service: a firewall or VPN proxy on the way answers for every "
            "port, so only the services below are the host's own")
    for n in r["names"]:
        add(f"DNS name: {n}")
    for p in r["ports"]:
        for sc in p["scripts"]:
            o = sc["output"]
            if sc["id"] == "ssl-cert":
                for line in o.splitlines():
                    line = line.strip()
                    if line.startswith(("Subject:", "Subject Alternative Name:", "Issuer:")):
                        add(f"TLS certificate on {p['port']}: {line[:300]}")
            elif sc["id"] == "http-title" and o and "Did not follow redirect" not in o:
                add(f"Web page title on {p['port']}: {o.splitlines()[0][:200]}")
            elif sc["id"] == "http-server-header" and o:
                add(f"Web server on {p['port']}: {o.splitlines()[0][:200]}")
            elif sc["id"] == "rdp-ntlm-info":
                for line in o.splitlines():
                    if any(k in line for k in ("DNS_Computer_Name", "DNS_Domain_Name", "Product_Version")):
                        add(f"Windows (RDP): {line.strip()}")
        if p["product"] == "OpenSSH":
            os_ = next((o for k, o in SSH_OS if p["version"].startswith(k)), "")
            if os_:
                add(f"Likely {os_} (from OpenSSH {p['version']})")
        prod = " ".join(x for x in (p["product"], p["version"], f"({p['extrainfo']})" if p["extrainfo"] else "") if x)
        if prod:
            add(f"{p['proto']}/{p['port']} {p['name']}: {prod}")
    for sc in r["scripts"]:
        if sc["id"] in ("smb-os-discovery", "nbstat"):
            for line in sc["output"].splitlines():
                if any(k in line for k in ("OS:", "Computer name", "FQDN", "Domain name", "NetBIOS name")):
                    add(f"Windows ({sc['id']}): {line.strip()}")
    return g[:20]


def run(ip: str, nmap: str | None = None, timeout: int = TIMEOUT, proc=None) -> dict:
    """Examine one private address; the parsed result, with the command that ran."""
    ip = check_ip(ip)
    nmap = nmap or nmap_path()
    if not nmap:
        raise ExamineError("nmap is not installed on this computer (brew install nmap)")
    cmd = command(nmap, ip)
    run_ = proc or subprocess.run
    try:
        done = run_(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ExamineError(f"nmap did not finish in {timeout} s")
    if done.returncode != 0 or not done.stdout.strip().startswith("<?xml"):
        raise ExamineError(f"nmap failed: {(done.stderr or done.stdout).strip()[:300]}")
    return {"ip": ip, "command": " ".join(cmd[1:-1]), **parse(done.stdout)}
