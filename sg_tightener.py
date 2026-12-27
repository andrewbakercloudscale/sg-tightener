#!/usr/bin/env python3
"""sg_tightener.py — Evidence-based security group CIDR tightening.

Replaces broad RFC 1918 ingress rules on AWS security groups with the
tightest covering CIDR blocks empirically observed in VPC flow logs.

Modes:
  analyse  Read flow logs (CloudWatch Logs or S3) and emit an
           approved JSON file: the observed source IPs and, for
           each, the destination address and port it reached.
           Before reading, the flow logs
           feeding the destination are checked with
           ec2:DescribeFlowLogs: the parse layout is derived from
           the configured log format, and a warning is raised when
           the format lacks pkt-srcaddr — without it, traffic that
           arrives through a transit gateway or NAT gateway is
           recorded under the intermediate interface's IP (the next
           hop), not the true source.
  plan     Read the approved file, the current SG inventory and the
           network interfaces, and emit a plan.json describing rules
           to revoke and rules to authorise. Each group keeps only
           the sources that reached an interface carrying it. Plans are signed with a state hash so
           apply refuses to run against a stale snapshot.
  apply    Execute a plan. Halts immediately on any single-group
           failure and prints the revert command.
  revert   Restore the exact pre-apply state from the manifest
           written by the most recent apply.

This module also exposes a pure-Python CIDR collapse function
(``collapse_ips_to_cidrs``) used by the test suite. It is part of
the CloudToRepo project: https://cloudtorepo.com

Usage:
  sg_tightener.py analyse  --region <r> [--days 90] [--out approved.json]
                           [--log-group <name> | --s3-bucket <b> --s3-prefix <p>
                            [--allow-unreadable <n>]]
  sg_tightener.py plan     --region <r> --approved approved.json
                           [--max-rules 60] [--tolerance 0.30]
                           [--prefix-threshold 24] [--min-prefix 32]
                           [--scanner <cidr> ...]
                           [--out plan.json]
                           [--no-coverage-check]
  sg_tightener.py apply    --plan plan.json [--region <r>] [--yes]
  sg_tightener.py revert   --manifest manifest-<ts>.json [--yes]
"""

from __future__ import annotations

__version__ = "5.69.0"

import argparse
import bisect
import contextlib
import dataclasses
import datetime as dt
import gzip
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import sys
import time
from typing import Callable, Iterable, Iterator, Sequence

try:
    import boto3
    import botocore
    from botocore.config import Config as BotoConfig
except ImportError:
    boto3 = None
    botocore = None
    BotoConfig = None

LOG = logging.getLogger("sg_tightener")


def _share_botocore_loader() -> None:
    """One botocore data loader for every session in this process. Each new session (one per account, per
    sign-in) otherwise lists botocore's data folders and un-gzips each service's model again when it makes its
    first client: reading 24 accounts at once spent most of the console's CPU there."""
    if botocore is None:
        return
    import threading

    from botocore import loaders as bl
    from botocore import session as bs

    if getattr(bs.Session, "_sg_shared_loader", False):
        return
    loaders: dict = {}
    lock = threading.Lock()

    def register(self):
        def make():
            path = self.get_config_variable("data_path")
            with lock:
                if path not in loaders:
                    loaders[path] = bl.create_loader(path)
                return loaders[path]

        self._components.lazy_register_component("data_loader", make)

    bs.Session._register_data_loader = register
    bs.Session._sg_shared_loader = True


_share_botocore_loader()

# --------------------------------------------------------------------------- #
# Credentials: profiles, IAM Identity Center (SSO), and friendly login errors
# --------------------------------------------------------------------------- #

# botocore exception class names that mean "not logged in" rather than "denied".
_LOGIN_ERRORS = {
    "SSOTokenLoadError": "the SSO login has expired or was never made",
    "UnauthorizedSSOTokenError": "the SSO login has expired",
    "TokenRetrievalError": "the SSO login has expired",
    "SSOError": "the SSO login failed",
    "NoCredentialsError": "no AWS credentials were found",
    "PartialCredentialsError": "the AWS credentials are incomplete",
    "ProfileNotFound": "that AWS profile does not exist",
    "NoRegionError": "no region is set",
}
# Error codes AWS returns when credentials have expired or are not recognised.
_LOGIN_CODES = {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId",
                "UnrecognizedClientException", "AuthFailure"}
_PROFILE: list = [None]


def add_profile_arg(parser: argparse.ArgumentParser) -> None:
    """Add --profile, which works for SSO (IAM Identity Center), role and key profiles alike."""
    parser.add_argument(
        "--profile",
        help="AWS profile to use, for example one set up with `aws configure sso` "
             "(default: the usual credential chain, including AWS_PROFILE)",
    )


def use_profile(profile: str | None) -> None:
    """Make every boto3 client in this process use `profile`. No-op for None."""
    _PROFILE[0] = profile or os.environ.get("AWS_PROFILE")
    if profile:
        _require_boto3()
        boto3.setup_default_session(profile_name=profile)


def login_hint(exc: BaseException, profile: str | None = None) -> str | None:
    """A plain message, with the command that fixes it, when `exc` means
    "you are not logged in"; None for every other error."""
    profile = profile or _PROFILE[0] or os.environ.get("AWS_PROFILE")
    flag = f" --profile {profile}" if profile else ""
    seen: set = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        names = {k.__name__ for k in type(exc).__mro__}
        for name, why in _LOGIN_ERRORS.items():
            if name in names:
                if name == "ProfileNotFound":
                    return (f"{why} ({exc}). List profiles with `aws configure list-profiles`, "
                            f"or create an SSO one with `aws configure sso`.")
                if name == "NoRegionError":
                    return f"{why}: pass --region (or --regions), or set AWS_REGION."
                if name.startswith(("SSO", "Unauthorized", "Token")):
                    return f"{why}. Log in again with: aws sso login{flag}"
                return (f"{why}. Log in with `aws sso login{flag}` (IAM Identity Center), "
                        f"or set AWS_PROFILE / pass --profile.")
        resp = getattr(exc, "response", None)
        code = (resp or {}).get("Error", {}).get("Code") if isinstance(resp, dict) else None
        if code in _LOGIN_CODES:
            return (f"AWS did not accept the credentials ({code}): they have probably expired. "
                    f"If you use SSO, log in again with: aws sso login{flag}")
        exc = exc.__cause__ or exc.__context__
    return None


def friendly_login_errors(main_fn: Callable) -> Callable:
    """Wrap a script's main(): a "not logged in" error becomes one line with the
    fix and exit code 1, instead of a traceback. Other errors pass through."""
    import functools

    @functools.wraps(main_fn)
    def wrapper(*a, **kw):
        try:
            return main_fn(*a, **kw)
        except SystemExit:
            raise
        except Exception as exc:  # re-raised unless it is a login error
            hint = login_hint(exc)
            if hint is None:
                raise
            LOG.error("%s", hint)
            return 1

    return wrapper

RFC1918_BLOCKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    # shared address space (RFC 6598): not RFC 1918, but private to the VPC like it. EKS gives pods addresses here
    # (custom networking), so treating it as public kept every pod a /32: hundreds of rules on one group
    ipaddress.ip_network("100.64.0.0/10"),
]
# never on the internet: the blocks above, this network, loopback, link-local, benchmarking, multicast and reserved
NOT_INTERNET_V4 = RFC1918_BLOCKS + [ipaddress.ip_network(c) for c in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
                                                                     "198.18.0.0/15", "224.0.0.0/3")]
WIDE_V4 = 16  # a public IPv4 range this wide or wider is as open as 0.0.0.0/0 (0.0.0.0/1 + 128.0.0.0/1 is all of it)


def wide_public_v4(cidr) -> bool:
    """0.0.0.0/0, or a public IPv4 range of WIDE_V4 or wider: open to the internet, for the exposure checks."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except (TypeError, ValueError):
        return False
    return net.version == 4 and net.prefixlen <= WIDE_V4 and not any(net.subnet_of(b) for b in NOT_INTERNET_V4)


DEFAULT_PREFIX_THRESHOLD = 24
EPHEMERAL = 32768  # ports from here up: where replies to a host's own connections land (sg_review folds them here)
DEFAULT_MIN_PREFIX = 32  # the narrowest IPv4 replacement plan writes: /32, one address (no floor)
# IPv6: a client is kept as its /64, the size of one subnet. Its own address changes within that /64 every
# day or so (temporary addresses, RFC 8981), so a /128 rule would break it. An IPv6 rule wider than a /64 is
# in scope when it is unique local (fc00::/7) or inside one of the account's own VPC IPv6 ranges: the IPv6
# counterparts of 10.0.0.0/8 rules. Public IPv6 ranges and ::/0 are left alone, as public IPv4 ranges are.
V6_SUBNET = 64
DEFAULT_V6_PREFIX_THRESHOLD = 64
ULA = ipaddress.ip_network("fc00::/7")
DEFAULT_TOLERANCE = 0.30
DEFAULT_MAX_RULES = 60
DEFAULT_DAYS = 90

# approved.json: v1 holds source IPs only; v2 adds ``flows``, the destination
# (address, port, protocol) each source reached. plan reads either.
APPROVED_SCHEMA_V1 = "sg-tightener.approved/v1"
APPROVED_SCHEMA_V2 = "sg-tightener.approved/v2"

# CloudWatch Logs Insights returns at most this many rows per query. A query
# that returns exactly this many has been cut off; see run_insights_query.
INSIGHTS_ROW_LIMIT = 10000


# --------------------------------------------------------------------------- #
# CIDR collapsing
# --------------------------------------------------------------------------- #

def _is_strict_rfc1918(net: ipaddress.IPv4Network) -> bool:
    return any(net.subnet_of(b) for b in RFC1918_BLOCKS)


def _normalise_ips(ips: Iterable[str]) -> list[ipaddress.IPv4Address]:
    out: list[ipaddress.IPv4Address] = []
    seen: set[ipaddress.IPv4Address] = set()
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except (ValueError, AttributeError):
            continue
        if not isinstance(addr, ipaddress.IPv4Address):
            continue
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def _normalise_ips6(ips: Iterable[str]) -> list[ipaddress.IPv6Address]:
    out: list[ipaddress.IPv6Address] = []
    seen: set[ipaddress.IPv6Address] = set()
    for ip in ips:
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv6Address) and addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def _home_of(base: int, plen: int) -> int:
    """Index of the RFC 1918 block holding (base, plen), or -1 for any other address."""
    for i, b in enumerate(RFC1918_BLOCKS):
        if plen >= b.prefixlen and (base >> (32 - b.prefixlen)) == (int(b.network_address) >> (32 - b.prefixlen)):
            return i
    return -1


def _count_in(xs: list[int], base: int, size: int) -> int:
    """How many of the sorted addresses ``xs`` fall in [base, base + size)."""
    return bisect.bisect_left(xs, base + size) - bisect.bisect_left(xs, base)


def _widen(a: int, home: int, tolerance: float, xs: list[int]) -> tuple[int, int]:
    """Widest block (base, prefix length) holding address ``a`` where (block_size - observed_in_block)/block_size
    <= tolerance: at least the /32, and never wider than a /``home``, the RFC 1918 block ``a`` belongs to. ``xs`` is
    the observed addresses, sorted. Whole numbers, because it runs once for every address of every rule."""
    best = 32
    for prefix in range(31, home - 1, -1):
        size = 1 << (32 - prefix)
        if (size - _count_in(xs, a & ~(size - 1), size)) / size <= tolerance:
            best = prefix
        else:
            break
    return a & ~((1 << (32 - best)) - 1), best


def _merge_blocks(blocks: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """ipaddress.collapse_addresses for IPv4 (base, prefix length) pairs."""
    out: list[tuple[int, int]] = []
    for base, plen in sorted(blocks):
        if out and base < out[-1][0] + (1 << (32 - out[-1][1])):
            continue  # inside the block before it
        out.append((base, plen))
        while len(out) > 1 and out[-2][1] == out[-1][1] and out[-2][0] ^ out[-1][0] == 1 << (32 - out[-1][1]):
            out[-2:] = [(out[-2][0], out[-2][1] - 1)]  # the two halves of the block one wider
    return out


def _tolerance_blocks(
    xs: list[int],
    tolerance: float,
    within: ipaddress.IPv4Network | None = None,
    min_prefix: int = DEFAULT_MIN_PREFIX,
) -> list[tuple[int, int, int]]:
    """Layer 1: every address widened as far as ``tolerance`` allows, merged.

    Returns disjoint (base, prefix length, observed count) blocks in address
    order. With ``within``, a block narrower than a /``min_prefix`` is widened
    to one (the default, 32, widens nothing), and a block that grew past
    ``within`` is clipped back to it.
    These blocks are the finest cover sg-tightener will ever grant: their
    headroom is what ``--tolerance`` buys.
    """
    blocks = set()
    bound = within and (int(within.network_address), within.prefixlen)
    for a in xs:
        home = _home_of(a, 32)
        base, plen = _widen(a, RFC1918_BLOCKS[home].prefixlen, tolerance, xs) if home >= 0 else (a, 32)
        if bound:
            if plen > min_prefix:  # only inside a rule: with no bound a floor could leave the RFC 1918 block
                base, plen = base & ~((1 << (32 - min_prefix)) - 1), min_prefix
            if plen < bound[1] or base & ~((1 << (32 - bound[1])) - 1) != bound[0]:
                base, plen = bound
        blocks.add((base, plen))
    return [(base, plen, _count_in(xs, base, 1 << (32 - plen))) for base, plen in _merge_blocks(blocks)]


_INF = float("inf")


class _Node:
    __slots__ = ("base", "cost", "left", "plen", "right", "waste")


class _Cover:
    """The least wasteful way to cover a set of blocks with at most k CIDRs.

    ``leaves`` are disjoint (base, prefix length, observed count) blocks that
    must all be covered, and only whole: a leaf is never split. A covering
    CIDR is only ever the smallest one around some of the leaves, so the
    candidates are the nodes of the compressed binary tree over them, and for
    each node the cheapest cover with k CIDRs follows from its two children
    (cost = addresses granted that were never observed). ``curve[k]`` is that
    cost for the whole set; ``blocks(k)`` returns the CIDRs, fewest first on a
    tie. Exact, and O(leaves x kmax) rather than exponential.
    """

    def __init__(self, leaves: list[tuple[int, int, int]], kmax: int, bits: int = 32):
        self.kmax = max(1, kmax)
        self.bits = bits  # 32: IPv4 addresses; 64: IPv6 /64 subnets (an address's top 64 bits)
        self.root = self._build(leaves, 0, len(leaves))
        self.curve = self.root.cost

    def _build(self, leaves, lo: int, hi: int) -> _Node:
        node = _Node()
        node.left = node.right = None
        bits = self.bits
        if hi - lo == 1:
            node.base, node.plen, count = leaves[lo]
            node.waste = (1 << (bits - node.plen)) - count
            node.cost = [_INF, node.waste]
            return node
        first = leaves[lo][0]
        last_base, last_plen, _ = leaves[hi - 1]
        last = last_base + (1 << (bits - last_plen)) - 1
        node.plen = bits - (first ^ last).bit_length()
        node.base = first & ~((1 << (bits - node.plen)) - 1)
        mid = node.base + (1 << (bits - 1 - node.plen))
        split = bisect.bisect_left(leaves, (mid,), lo, hi)
        node.left = self._build(leaves, lo, split)
        node.right = self._build(leaves, split, hi)
        size = 1 << (bits - node.plen)
        node.waste = size - sum(c for _b, _p, c in leaves[lo:hi])
        left, right = node.left.cost, node.right.cost
        cap = min(self.kmax, len(left) - 1 + len(right) - 1)
        cost = [_INF] * (cap + 1)
        for i in range(1, len(left)):
            li = left[i]
            for j in range(1, min(len(right), cap - i + 1)):
                v = li + right[j]
                if v < cost[i + j]:  # noqa: PLR1730 (hot loop; min() is slower)
                    cost[i + j] = v
        cost[1] = node.waste
        for k in range(2, cap + 1):
            cost[k] = min(cost[k], node.waste, cost[k - 1])
        node.cost = cost
        return node

    def cost(self, k: int) -> float:
        return self.curve[min(k, len(self.curve) - 1)] if k >= 1 else _INF

    def blocks(self, k: int) -> list[ipaddress.IPv4Network]:
        out: list[ipaddress.IPv4Network] = []
        self._pick(self.root, k, out)
        return sorted(out, key=lambda n: (int(n.network_address), n.prefixlen))

    def _pick(self, node: _Node, k: int, out: list) -> None:
        cost = node.cost
        k = min(max(k, 1), len(cost) - 1)
        while k > 1 and cost[k] == cost[k - 1]:
            k -= 1
        if cost[k] == node.waste or node.left is None:
            out.append(ipaddress.ip_network((node.base, node.plen)) if self.bits == 32
                       else ipaddress.IPv6Network((node.base << (128 - self.bits), node.plen)))
            return
        left, right = node.left.cost, node.right.cost
        for i in range(max(1, k - len(right) + 1), min(len(left) - 1, k - 1) + 1):
            if left[i] + right[k - i] == cost[k]:
                self._pick(node.left, i, out)
                self._pick(node.right, k - i, out)
                return
        raise AssertionError("cover reconstruction failed")  # pragma: no cover


def _split_budget(curves: list[Callable[[int], float]], sizes: list[int], budget: int) -> list[int]:
    """Slots per cover that minimise the total waste, at least one each.

    ``curves[i](k)`` is cover i's waste with k CIDRs, flat beyond ``sizes[i]``.
    Exact (a knapsack over the covers), and the fewest slots on a tie. When
    the covers outnumber the budget, each gets one and the result is over it.
    """
    n = len(curves)
    if n == 0:
        return []
    if budget <= n:
        return [1] * n
    # best[b]: least waste of the covers so far using exactly b slots.
    best = [0.0] + [_INF] * budget
    choice: list[list[int]] = []
    for i, curve in enumerate(curves):
        nxt = [_INF] * (budget + 1)
        pick = [0] * (budget + 1)
        top = min(sizes[i], budget - (n - 1 - i))
        for b in range(i, budget + 1):
            if best[b] == _INF:
                continue
            for k in range(1, min(top, budget - b) + 1):
                v = best[b] + curve(k)
                if v < nxt[b + k]:
                    nxt[b + k], pick[b + k] = v, k
        best = nxt
        choice.append(pick)
    b = min(range(budget + 1), key=lambda x: (best[x], x))
    out = [0] * n
    for i in range(n - 1, -1, -1):
        out[i] = choice[i][b]
        b -= out[i]
    return out


def _smallest_covering(
    a: ipaddress.IPv4Network,
    b: ipaddress.IPv4Network,
) -> ipaddress.IPv4Network | None:
    """The smallest CIDR holding both, or None when they sit in different RFC 1918 blocks."""
    if not any(a.subnet_of(blk) and b.subnet_of(blk) for blk in RFC1918_BLOCKS):
        return None
    lo = min(int(a.network_address), int(b.network_address))
    hi = max(int(a.broadcast_address), int(b.broadcast_address))
    plen = 32 - (lo ^ hi).bit_length()
    return ipaddress.ip_network((lo & ~((1 << (32 - plen)) - 1), plen))


def collapse_ips_to_cidrs(
    ips: Sequence[str],
    max_rules: int = DEFAULT_MAX_RULES,
    tolerance: float = DEFAULT_TOLERANCE,
) -> list[str]:
    """Collapse observed IPs into a CIDR list <= max_rules in size.

    Layer 1: widen each IP to the widest block respecting ``tolerance`` (never
    past its RFC 1918 block), and merge.
    Layer 2: if that is over budget, choose the at most ``max_rules`` CIDRs
    that cover those blocks granting the fewest never-observed addresses
    (see _Cover), sharing the budget across the RFC 1918 blocks the same way.
    Public addresses are never merged with anything.

    Returns sorted ``"a.b.c.d/p"`` strings.
    """
    xs = sorted({int(a) for a in _normalise_ips(ips)})
    if not xs:
        return []
    t = max(0.0, min(1.0, tolerance))
    leaves = _tolerance_blocks(xs, t)
    if len(leaves) <= max_rules:
        return [str(ipaddress.ip_network((b, p))) for b, p, _c in leaves]

    by_home: dict[int, list] = {}
    singles = []
    for leaf in leaves:
        home = _home_of(leaf[0], leaf[1])
        if home < 0:
            singles.append([leaf])
        else:
            by_home.setdefault(home, []).append(leaf)
    covers = [_Cover(g, max_rules) for g in list(by_home.values()) + singles]
    slots = _split_budget([c.cost for c in covers], [len(c.curve) - 1 for c in covers], max_rules)
    nets = [n for c, k in zip(covers, slots) for n in c.blocks(k)]
    LOG.warning(
        "%d blocks at tolerance %.2f exceed the %d rule budget; merged into %d with the fewest "
        "extra addresses — request a quota increase from AWS Support to keep precision",
        len(leaves), t, max_rules, len(nets),
    )
    if len(nets) > max_rules:
        LOG.warning("%d public addresses cannot be merged: %d rules needed, budget %d",
                    len(singles), len(nets), max_rules)
    nets.sort(key=lambda n: (int(n.network_address), n.prefixlen))
    return [str(n) for n in nets]


# --------------------------------------------------------------------------- #
# Eligibility
# --------------------------------------------------------------------------- #

def _widen6(ids: list[int], tolerance: float, floor: int) -> list[tuple[int, int, int]]:
    """IPv6 layer 1, in /64 units: each /64 widened while at most ``tolerance`` of the block was never seen,
    never wider than a /``floor``. Disjoint (base, prefix length, /64s seen) blocks in order."""
    nets = set()
    for a in ids:
        best = V6_SUBNET
        for plen in range(V6_SUBNET - 1, floor - 1, -1):
            size = 1 << (V6_SUBNET - plen)
            if (size - _count_in(ids, a & ~(size - 1), size)) / size <= tolerance:
                best = plen
            else:
                break
        size = 1 << (V6_SUBNET - best)
        nets.add((a & ~(size - 1), best))
    out = []
    for base, plen in sorted(nets, key=lambda n: (n[0], n[1])):
        end = base + (1 << (V6_SUBNET - plen))
        if out and base < out[-1][0] + (1 << (V6_SUBNET - out[-1][1])):
            continue  # inside the block before it
        out.append((base, plen, _count_in(ids, base, end - base)))
    return out


def _rule_cover6(original: ipaddress.IPv6Network, ips: list[str], kmax: int, tolerance: float) -> _Cover:
    """The cover of the IPv6 sources inside ``original``, by /64, that never leaves it."""
    ids = sorted({int(a) >> (128 - V6_SUBNET) for a in _normalise_ips6(ips) if a in original})
    floor = min(original.prefixlen, V6_SUBNET)
    return _Cover(_widen6(ids, tolerance, floor), kmax, bits=V6_SUBNET)


def collapse_ipv6_to_cidrs(
    ips: Sequence[str],
    max_rules: int = DEFAULT_MAX_RULES,
    tolerance: float = DEFAULT_TOLERANCE,
    within: str | None = None,
) -> list[str]:
    """IPv6 sources as at most ``max_rules`` CIDRs: each source's /64, widened as ``tolerance`` allows (never
    past ``within``, or a /48 without it), then merged with the fewest unused /64s when over the budget.
    Without ``within``, sources in different /32s (different networks' allocations) are never merged.
    Sorted CIDR strings."""
    net = ipaddress.IPv6Network(within, strict=False) if within else None
    addrs = [a for a in _normalise_ips6(ips) if net is None or a in net]
    if not addrs:
        return []
    ids = sorted({int(a) >> (128 - V6_SUBNET) for a in addrs})
    t = max(0.0, min(1.0, tolerance))
    leaves = _widen6(ids, t, min(net.prefixlen, V6_SUBNET) if net else 48)
    nets = [ipaddress.IPv6Network((b << (128 - V6_SUBNET), p)) for b, p, _c in leaves]
    if len(leaves) > max_rules:
        if net is not None:
            homes = [leaves]
        else:  # one cover per /32: a merge never spans two networks' allocations
            by: dict[int, list] = {}
            for leaf in leaves:
                by.setdefault(leaf[0] >> 32, []).append(leaf)
            homes = list(by.values())
        covers = [_Cover(h, max_rules, bits=V6_SUBNET) for h in homes]
        slots = _split_budget([c.cost for c in covers], [len(c.curve) - 1 for c in covers], max_rules)
        nets = [n for c, k in zip(covers, slots) for n in c.blocks(k)]
        if net is not None:
            nets = [n if n.subnet_of(net) else net for n in nets]
    return [str(n) for n in sorted(set(ipaddress.collapse_addresses(nets)),
                                   key=lambda n: (int(n.network_address), n.prefixlen))]


def rule_is_eligible6(
    cidr: str | None,
    own: Iterable[str] = (),
    prefix_threshold: int = DEFAULT_V6_PREFIX_THRESHOLD,
) -> bool:
    """An IPv6 rule is in scope iff it is wider than ``prefix_threshold`` (a /64) and unique local or inside
    one of ``own`` (the account's VPC IPv6 ranges). ::/0 and public IPv6 ranges are left untouched."""
    if not cidr:
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if not isinstance(net, ipaddress.IPv6Network) or not 0 < net.prefixlen < prefix_threshold:
        return False
    if net.subnet_of(ULA):
        return True
    for c in own:
        try:
            o = ipaddress.ip_network(c, strict=False)
        except ValueError:
            continue
        if o.version == 6 and net.subnet_of(o):
            return True
    return False


def rule_is_eligible(
    cidr: str | None,
    prefix_threshold: int = DEFAULT_PREFIX_THRESHOLD,
) -> bool:
    """A rule is in-scope iff it is a strict RFC 1918 subset and shorter
    than the configured prefix threshold. Anything else — including
    0.0.0.0/0, overlapping non-private ranges, security-group references,
    IPv6, and already-tight CIDRs — is left untouched."""
    if not cidr:
        return False
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if not isinstance(net, ipaddress.IPv4Network):
        return False
    if not _is_strict_rfc1918(net):
        return False
    return net.prefixlen < prefix_threshold


# --------------------------------------------------------------------------- #
# Port range merging
# --------------------------------------------------------------------------- #

def merge_port_ranges(
    ranges: Iterable[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Merge adjacent or overlapping (from, to) ranges into smallest spanning ranges."""
    items = sorted((min(a, b), max(a, b)) for a, b in ranges)
    if not items:
        return []
    merged: list[tuple[int, int]] = [items[0]]
    for lo, hi in items[1:]:
        last_lo, last_hi = merged[-1]
        if lo <= last_hi + 1:
            merged[-1] = (last_lo, max(last_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


# --------------------------------------------------------------------------- #
# Plan signing
# --------------------------------------------------------------------------- #

def state_hash(payload: object) -> str:
    blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


# --------------------------------------------------------------------------- #
# AWS helpers (only used by analyse/plan/apply/revert main entry points)
# --------------------------------------------------------------------------- #

def _require_boto3() -> None:
    if boto3 is None:
        sys.stderr.write(
            "boto3 is required. Activate the venv created by ./install.sh\n"
        )
        sys.exit(2)


def _client(service: str, region: str | None = None):
    _require_boto3()
    cfg = BotoConfig(retries={"max_attempts": 10, "mode": "adaptive"})
    return boto3.client(service, region_name=region, config=cfg)


def _list_security_groups(region: str) -> list[dict]:
    ec2 = _client("ec2", region)
    out: list[dict] = []
    paginator = ec2.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        out.extend(page.get("SecurityGroups", []))
    return out


# --------------------------------------------------------------------------- #
# Flow-log configuration preflight
# --------------------------------------------------------------------------- #
# VPC flow logs only record the TRUE origin of traffic that reaches an
# interface through an intermediate hop — a transit gateway attachment ENI,
# a NAT gateway ENI, an EKS pod behind a node ENI — in the version-3
# ``pkt-srcaddr`` field. The DEFAULT log format stops at version 2: for such
# flows its ``srcaddr`` contains the private IP of the INTERMEDIATE interface
# (the next hop), not the client. An approved list built from default-format
# logs in a transit-gateway estate therefore contains TGW/NAT infrastructure
# addresses and misses the real client CIDRs. These checks verify the flow
# logs feeding the analysis before any list is written.

DEFAULT_LOG_FORMAT_FIELDS = [
    "version", "account-id", "interface-id", "srcaddr", "dstaddr",
    "srcport", "dstport", "protocol", "packets", "bytes",
    "start", "end", "action", "log-status",
]

# Custom format we recommend when warning: original addresses, direction,
# and everything the default format already provided.
RECOMMENDED_LOG_FORMAT = (
    "${version} ${account-id} ${interface-id} ${srcaddr} ${dstaddr} "
    "${srcport} ${dstport} ${protocol} ${packets} ${bytes} ${start} ${end} "
    "${action} ${log-status} ${pkt-srcaddr} ${pkt-dstaddr} ${flow-direction}"
)


def parse_log_format(log_format: str) -> list[str]:
    """Ordered field names from a flow-log format string (``${field} ...``)."""
    return re.findall(r"\$\{([a-z0-9-]+)\}", log_format or "")


PARQUET_READ_BY = ("can be read only by the console or sg_review, when the flow log uses Hive-compatible partitions "
                   "and Athena is set up for its bucket and prefix (docs/flow-logs-s3.md)")


@dataclasses.dataclass
class FlowLogCheck:
    fields: list[str]        # ordered fields the parsers should use
    warnings: list[str]
    errors: list[str]        # fatal: the analysis output would be garbage
    verified: bool           # True when a matching flow-log config was found
    # ResourceIds (vpc-/subnet-/eni-) the matched flow logs capture, or None
    # when unknown. plan refuses to tighten groups outside them.
    resources: list[str] | None = None


def check_flow_log_config(
    flow_logs: list[dict],
    accepted_only: bool = True,
    traffic: str | None = None,
) -> FlowLogCheck:
    """Evaluates the describe_flow_logs entries that feed the analysis
    destination and returns the parse field order plus warnings/errors.

    ``traffic`` is what the caller needs: "ACCEPT", "REJECT" or "ALL". It
    defaults from ``accepted_only``. For "ALL" (the viewer export) a flow log
    that captures only one side is a warning, not an error: half the picture
    is still worth showing, as long as the reader is told.
    """
    if traffic is None:
        traffic = "ACCEPT" if accepted_only else "REJECT"
    warnings: list[str] = []
    errors: list[str] = []

    # a flow log that writes Parquet is not read here: it is no coverage, and its format and traffic type bind nothing
    is_parquet = lambda fl: (fl.get("LogDestinationType") != "cloud-watch-logs"
                             and (fl.get("DestinationOptions") or {}).get("FileFormat") == "parquet")
    parquet = [fl for fl in flow_logs if is_parquet(fl)]
    flow_logs = [fl for fl in flow_logs if not is_parquet(fl)]
    for fl in parquet:
        warnings.append(f"flow log {fl.get('FlowLogId', '?')} delivers Parquet files, which are not read here: the "
                        "traffic it logs " + PARQUET_READ_BY)

    if parquet and not flow_logs:
        warnings.append("only Parquet flow logs deliver to this destination, so no group is known to be covered by "
                        "the text read from it: plan will leave every group alone")
    if not flow_logs:
        return FlowLogCheck(
            fields=list(DEFAULT_LOG_FORMAT_FIELDS),
            warnings=warnings + [
                f"no flow log delivering {'text ' if parquet else ''}to this destination was found in this "
                "account/region, so the log format cannot be verified (the logs "
                "may be delivered from another account). Analysis will assume "
                "the DEFAULT format — if these logs use a custom format the "
                "parsed columns WILL be wrong. Note the default format has no "
                "pkt-srcaddr field: traffic arriving through a transit gateway "
                "or NAT gateway is recorded with the intermediate interface's "
                "IP (the next hop), not the true source."
            ],
            errors=[],
            verified=False,
            # only Parquet flow logs here: whatever text is read, none of them wrote it, so nothing is known covered
            resources=[] if parquet else None,
        )

    for fl in flow_logs:
        flid = fl.get("FlowLogId", "?")
        status = fl.get("FlowLogStatus", "")
        if status != "ACTIVE":
            warnings.append(f"flow log {flid} status is {status or 'unknown'}, not ACTIVE — its data may be stale or absent")
        if fl.get("DeliverLogsErrorMessage"):
            warnings.append(f"flow log {flid} reports a delivery error: {fl['DeliverLogsErrorMessage']}")
        ttype = fl.get("TrafficType", "")
        if traffic == "ACCEPT" and ttype == "REJECT":
            errors.append(f"flow log {flid} captures REJECT traffic only — an accepted-traffic analysis would observe nothing")
        if traffic == "REJECT" and ttype == "ACCEPT":
            errors.append(f"flow log {flid} captures ACCEPT traffic only — a rejected-traffic analysis would observe nothing")
        if traffic == "ALL" and ttype in ("ACCEPT", "REJECT"):
            warnings.append(f"flow log {flid} captures {ttype} traffic only — the other side will be missing from the picture")

    resources = sorted({fl["ResourceId"] for fl in flow_logs if fl.get("ResourceId")}) or None
    formats = {fl.get("LogFormat") or "" for fl in flow_logs}
    if len(formats) > 1:
        errors.append(
            "the flow logs feeding this destination use DIFFERENT log formats; "
            "records in one destination cannot be parsed positionally when the "
            "column order varies per record. Align the formats or split the "
            "destinations."
        )
        return FlowLogCheck(list(DEFAULT_LOG_FORMAT_FIELDS), warnings, errors, verified=True,
                            resources=resources)

    fields = parse_log_format(next(iter(formats)))
    if not fields:
        fields = list(DEFAULT_LOG_FORMAT_FIELDS)

    if "action" not in fields:
        errors.append("log format has no ${action} field — accepted traffic cannot be distinguished from rejected traffic")
    if "srcaddr" not in fields and "pkt-srcaddr" not in fields:
        errors.append("log format has neither ${srcaddr} nor ${pkt-srcaddr} — there is no source address to analyse")

    if "pkt-srcaddr" not in fields:
        warnings.append(
            "log format has no ${pkt-srcaddr} (v3) field. For traffic that "
            "reaches an interface through an intermediate hop — a transit "
            "gateway attachment ENI or a NAT gateway ENI — ${srcaddr} records "
            "the intermediate interface's private IP (the NEXT HOP), not the "
            "original client. Approved lists built from these logs can contain "
            "TGW/NAT infrastructure addresses and miss the real client CIDRs. "
            "Flow logs cannot be edited in place: create a replacement flow "
            f"log with a custom format such as: {RECOMMENDED_LOG_FORMAT}"
        )
    if "flow-direction" not in fields:
        warnings.append(
            "log format has no ${flow-direction} (v5) field — ingress and "
            "egress records cannot be separated, so the destinations of "
            "OUTBOUND connections also appear as observed sources and inflate "
            "the approved list."
        )

    return FlowLogCheck(fields, warnings, errors, verified=True, resources=resources)


def _describe_matching_flow_logs(region: str, log_group: str | None, s3_bucket: str | None):
    """Fetches flow-log configs that deliver to the analysis destination.
    Returns None when the API call itself fails (missing ec2:DescribeFlowLogs
    permission, endpoint issues) so the caller can degrade to a warning."""
    try:
        ec2 = _client("ec2", region)
        all_logs: list[dict] = []
        paginator = ec2.get_paginator("describe_flow_logs")
        for page in paginator.paginate():
            all_logs.extend(page.get("FlowLogs", []))
    except Exception as exc:  # noqa: BLE001 — any API failure degrades to "unverified"
        LOG.warning("could not verify flow-log configuration (ec2:DescribeFlowLogs failed: %s)", exc)
        return None

    matched = []
    for fl in all_logs:
        dest_type = fl.get("LogDestinationType", "cloud-watch-logs")
        if log_group and dest_type == "cloud-watch-logs" and fl.get("LogGroupName") == log_group:
            matched.append(fl)
        elif s3_bucket and dest_type == "s3":
            # LogDestination is arn:aws:s3:::bucket or arn:aws:s3:::bucket/prefix
            dest = fl.get("LogDestination", "")
            bucket = dest.split(":::", 1)[-1].split("/", 1)[0]
            if bucket == s3_bucket:
                matched.append(fl)
    return matched


# --------------------------------------------------------------------------- #
# Analyse
# --------------------------------------------------------------------------- #

@dataclasses.dataclass
class AnalyseConfig:
    region: str
    days: int
    log_group: str | None
    s3_bucket: str | None
    s3_prefix: str | None
    out_path: str
    accepted_only: bool = True
    # When set, the window is this many hours and ``days`` is ignored.
    hours: int | None = None
    traffic: str | None = None  # "ACCEPT" | "REJECT" | "ALL"; default from accepted_only
    allow_unreadable: int = 0  # S3 objects the read may go on without; their keys land in unread_objects
    unread_objects: list[str] = dataclasses.field(default_factory=list)
    interfaces_logged: set[str] = dataclasses.field(default_factory=set)  # filled as an S3 analysis reads its lines
    # interface -> the (start, end) of each interval AWS lost records in: set as the flows are read, None if untold
    records_lost: dict[str, list[tuple[int, int]]] | None = None
    lost_unread: int = 0  # the lines that may be such an interval, and whose times could not be read

    def window(self, now: dt.datetime | None = None) -> tuple[dt.datetime, dt.datetime]:
        end = now or dt.datetime.now(dt.timezone.utc)
        span = dt.timedelta(hours=self.hours) if self.hours else dt.timedelta(days=self.days)
        return end - span, end


def build_cloudwatch_query(fields: list[str], accepted_only: bool = True) -> tuple[str, str]:
    """Builds the Logs Insights query for the given log format and returns
    (query, result_field_name).

    CloudWatch auto-discovers named fields (srcAddr, action, ...) ONLY for
    default-format VPC flow logs. Custom-format records must be split
    positionally out of @message, otherwise the query silently returns
    nothing — so the query is derived from the actual configured format."""
    wanted_action = "ACCEPT" if accepted_only else "REJECT"
    if fields == DEFAULT_LOG_FORMAT_FIELDS:
        query = (
            "fields srcAddr, action | "
            f"filter action = \"{wanted_action}\" | "
            "stats count() by srcAddr | "
            f"limit {INSIGHTS_ROW_LIMIT}"
        )
        return query, "srcAddr"

    idx = {f: i for i, f in enumerate(fields)}
    pattern = " ".join("*" for _ in fields)
    aliases = ", ".join(f"f{i}" for i in range(len(fields)))
    src = f"f{idx['pkt-srcaddr']}" if "pkt-srcaddr" in idx else f"f{idx['srcaddr']}"
    query = (
        f"fields @message | parse @message \"{pattern}\" as {aliases} | "
        f"filter f{idx['action']} = \"{wanted_action}\" | "
    )
    if "flow-direction" in idx:
        query += f"filter f{idx['flow-direction']} = \"ingress\" | "
    query += f"stats count() by {src} | limit {INSIGHTS_ROW_LIMIT}"
    return query, src


# Field names Logs Insights discovers on its own for DEFAULT-format flow logs.
_DISCOVERED_FIELD = {
    "version": "version", "account-id": "accountId", "interface-id": "interfaceId",
    "srcaddr": "srcAddr", "dstaddr": "dstAddr", "srcport": "srcPort",
    "dstport": "dstPort", "protocol": "protocol", "packets": "packets",
    "bytes": "bytes", "start": "startTime", "end": "endTime", "action": "action",
    "log-status": "logStatus",
}

# Logical record keys (as flow_records names them) -> flow-log fields, best first.
_LOGICAL_FIELDS = {
    "src": ("pkt-srcaddr", "srcaddr"),
    "dst": ("pkt-dstaddr", "dstaddr"),
    "srcport": ("srcport",),
    "dstport": ("dstport",),
    "protocol": ("protocol",),
    "action": ("action",),
    "packets": ("packets",),
    "bytes": ("bytes",),
    "interface": ("interface-id",),
    "start": ("start",),
    "end": ("end",),
    "status": ("log-status",),
}

# What a format needs to tell which interface lost records, and when: AWS then writes a line with log-status
# SKIPDATA for the interval, and "-" for all but these.
_LOST_FIELDS = ("interface-id", "log-status", "start", "end")


def build_flow_stats_query(
    fields: list[str],
    *,
    by: Sequence[str],
    action: str | None = None,
    ingress_only: bool = True,
    bin_seconds: int | None = None,
    lost: bool = False,
) -> tuple[str, dict[str, str]]:
    """Logs Insights ``stats`` query over flow-log records, grouped by
    logical keys (``src``, ``dst``, ``dstport``, ``protocol``, ``action`` ...).

    Returns (query, columns) where ``columns`` maps each logical key, plus
    ``records``, ``packets``, ``bytes`` and ``bucket`` (when binned), to the
    name the result rows carry. Like build_cloudwatch_query, the query reads
    discovered field names for the default format and splits @message
    positionally for any custom one, and prefers pkt-srcaddr/pkt-dstaddr.

    With ``lost`` (the format must have _LOST_FIELDS) the answer also has a row
    for each interval AWS lost records in, whatever ``action`` and
    ``ingress_only`` ask: ``lost_from`` is its start, and 0 in the row of a
    flow, and ``lost_to`` its end. Asked for here and not in a query of its
    own, which would be billed for scanning the log a second time.
    """
    default = list(fields) == DEFAULT_LOG_FORMAT_FIELDS
    idx = {f: i for i, f in enumerate(fields)}

    def ref(logical: str) -> str:
        for name in _LOGICAL_FIELDS[logical]:
            if name in idx:
                return _DISCOVERED_FIELD[name] if default else f"f{idx[name]}"
        raise ValueError(f"flow-log format has no field for {logical!r}")

    if default:
        query = "fields @timestamp"
    else:
        pattern = " ".join("*" for _ in fields)
        aliases = ", ".join(f"f{i}" for i in range(len(fields)))
        query = f"fields @message | parse @message \"{pattern}\" as {aliases}"
    or_lost = f" or {ref('status')} = \"SKIPDATA\"" if lost else ""
    if action:
        query += f" | filter {ref('action')} = \"{action}\"{or_lost}"
    if ingress_only and "flow-direction" in idx and not default:
        query += f" | filter f{idx['flow-direction']} = \"ingress\"{or_lost}"

    columns = {key: ref(key) for key in by}
    group = [columns[key] for key in by]
    stats = ["count(*) as records"]
    columns["records"] = "records"
    for metric in ("packets", "bytes"):
        if any(n in idx for n in _LOGICAL_FIELDS[metric]):
            stats.append(f"sum({ref(metric)}) as {metric}_sum")
            columns[metric] = f"{metric}_sum"
    if bin_seconds:
        group.append(f"bin({int(bin_seconds)}s)")
        columns["bucket"] = f"bin({int(bin_seconds)}s)"
    if lost:  # 1 for the 8 letters of SKIPDATA and 0 for the OK of a flow, times the start: only strlen() and arithmetic
        # shortcut: a row for each interval lost, so a log that lost thousands is split into more queries; group them by
        # the hour if that is ever seen. Where the status is the last field, a line of an older, longer format has more
        # than OK in it and reads as a lost interval of its own: put a field after it if that is ever seen
        query += f" | fields (strlen({ref('status')}) - 2) / 6 * {ref('start')} as lost_from"
        stats.append(f"max({ref('end')}) as lost_to")
        group.append("lost_from")
    query += f" | stats {', '.join(stats)} by {', '.join(group)} | limit {INSIGHTS_ROW_LIMIT}"
    return query, columns


def run_insights_query(
    logs,
    log_group: str,
    query: str,
    start: dt.datetime,
    end: dt.datetime,
    *,
    limit: int | None = None,
    min_window: dt.timedelta = dt.timedelta(minutes=1),
    poll_seconds: float = 1.0,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict[str, str]]:
    """Run a Logs Insights query over [start, end] and return every row.

    Insights stops at ``limit`` rows without saying so. Returning that
    partial answer is how an approved list silently loses sources and the
    plan then revokes their access. So a result that reaches the limit is
    thrown away and the window is split in half, recursively, until every
    part fits. The caller merges the parts: every query used here is a
    ``stats ... by`` whose rows can be combined across windows.

    Raises RuntimeError when the query fails, or when a window of
    ``min_window`` still reaches the limit (refuse rather than truncate).
    The older half of a split that the log group no longer holds, or never
    did, gives no rows and a warning.
    Rows are returned as {field: value} dicts.
    """
    limit = INSIGHTS_ROW_LIMIT if limit is None else limit
    resp = logs.start_query(
        logGroupName=log_group,
        startTime=int(start.timestamp()),
        endTime=int(end.timestamp()),
        queryString=query,
    )
    qid = resp["queryId"]
    while True:
        result = logs.get_query_results(queryId=qid)
        status = result.get("status")
        if status in ("Complete", "Failed", "Cancelled", "Timeout"):
            break
        sleep(poll_seconds)
    if status != "Complete":
        raise RuntimeError(
            f"Logs Insights query on {log_group} ended with status {status} "
            f"for {start.isoformat()} to {end.isoformat()} — refusing to "
            "continue with a partial view"
        )
    rows = result.get("results", [])
    if len(rows) < limit:
        return [{c["field"]: c.get("value", "") for c in row} for row in rows]

    if end - start <= min_window:
        raise RuntimeError(
            f"Logs Insights returned {len(rows)} rows (its limit) even for the "
            f"{int((end - start).total_seconds())}s window starting "
            f"{start.isoformat()}; the answer would be truncated. Narrow the "
            "query (fewer interfaces, a smaller --days) rather than act on it."
        )
    mid = start + (end - start) / 2
    # Insights takes whole seconds; keep the halves from overlapping.
    mid = mid.replace(microsecond=0)
    LOG.info(
        "Logs Insights hit its %d-row limit for %s to %s; splitting the window",
        limit, start.isoformat(), end.isoformat(),
    )
    try:
        first = run_insights_query(logs, log_group, query, start, mid, limit=limit,
                                   min_window=min_window, poll_seconds=poll_seconds, sleep=sleep)
    except botocore.exceptions.ClientError as exc:
        # AWS refuses a window that ends before the group was created or past its retention. It answered the whole
        # window, so the group holds the later part of it and nothing of this half.
        if (exc.response.get("Error", {}).get("Code") != "MalformedQueryException"
                or not ("creation time" in str(exc) or "retention" in str(exc))):
            raise
        LOG.warning("%s holds nothing from %s to %s: before it was created, or older than its retention",
                    log_group, start.isoformat(), mid.isoformat())
        first = []
    second = run_insights_query(logs, log_group, query, mid + dt.timedelta(seconds=1), end,
                                limit=limit, min_window=min_window,
                                poll_seconds=poll_seconds, sleep=sleep)
    return first + second


def _analyse_from_cloudwatch(cfg: AnalyseConfig, fields: list[str]) -> list[str]:
    logs = _client("logs", cfg.region)
    start, end = cfg.window()
    query, src_field = build_cloudwatch_query(fields, cfg.accepted_only)
    rows = run_insights_query(logs, cfg.log_group, query, start, end)
    # '-' is the flow-log placeholder for "not applicable" (e.g. pkt-srcaddr
    # on records where it could not be computed) — never a real source.
    return sorted({
        row[src_field]
        for row in rows
        if row.get(src_field) and row[src_field] != "-"
    })


# The logical keys a flow in approved.json carries: who (src) reached what
# (dst, dstport) over which protocol, logged by which interface. src, dst and
# dstport are required for per-group planning; protocol and interface are used
# when the format has them (interface makes attribution exact where VPCs reuse
# addresses).
_FLOW_KEYS = ("src", "dst", "dstport", "protocol", "interface")


def flow_keys_for(fields: list[str]) -> tuple[str, ...] | None:
    """The flow keys ``fields`` can supply, or None when the format has no
    destination address or port (then only source IPs can be recorded and
    ``plan`` falls back to per-rule evidence)."""
    keys = tuple(k for k in _FLOW_KEYS if any(n in fields for n in _LOGICAL_FIELDS[k]))
    if not {"src", "dst", "dstport"} <= set(keys):
        return None
    return keys


def _flow_entry(src: str | None, dst: str | None, dstport, protocol: str | None,
                interface: str | None = None) -> dict | None:
    """One approved.json flow, or None when there is no usable source.
    '-' (flow-log "not applicable") becomes None for dst, protocol and
    interface."""
    if not src or src == "-":
        return None
    port = dstport if isinstance(dstport, int) or dstport is None else _int_or_none(dstport)
    return {
        "src": src,
        "dst": dst if dst and dst != "-" else None,
        "dstport": port,
        "protocol": protocol if protocol and protocol != "-" else None,
        "interface": interface if interface and interface != "-" else None,
    }


def _sorted_flows(flows: Iterable[dict]) -> list[dict]:
    unique = {(f["src"], f["dst"], f["dstport"], str(f["protocol"] or ""), f.get("interface"), f.get("dstport_to")): f for f in flows}
    return [unique[k] for k in sorted(
        unique, key=lambda k: (k[0], k[1] or "", -1 if k[2] is None else k[2], k[3], k[4] or ""))]


def _note_lost(cfg: AnalyseConfig, interface: str, since: str | None, until: str | None) -> None:
    """Keep an interval AWS lost records in, or count it when its times cannot be read: Insights can leave out what it
    cannot work out. From 0 is the row of a flow (build_flow_stats_query)."""
    try:  # float: Insights may write a number it worked out as 1.7664E9
        start = int(float(since))
        if start:
            span = start, int(float(until))
            cfg.records_lost.setdefault(interface, []).append(span)
    except (TypeError, ValueError, OverflowError):
        cfg.lost_unread += 1


def _analyse_flows_from_cloudwatch(cfg: AnalyseConfig, fields: list[str], lost: bool = False) -> list[dict] | None:
    """Accepted ingress flows as (src, dst, dstport, protocol), or None when
    the log format records no destination (the caller falls back to IPs).
    With ``lost``, the same query fills ``cfg.records_lost``."""
    keys = flow_keys_for(fields)
    if keys is None:
        return None
    logs = _client("logs", cfg.region)
    start, end = cfg.window()
    query, columns = build_flow_stats_query(
        fields, by=keys, action="ACCEPT" if cfg.accepted_only else "REJECT", ingress_only=True, lost=lost)
    rows = run_insights_query(logs, cfg.log_group, query, start, end)
    if lost:
        cfg.records_lost = {}
        for row in rows:
            _note_lost(cfg, row[columns["interface"]], row.get("lost_from"), row.get("lost_to"))
    flows = []
    for row in rows:
        entry = _flow_entry(*(row.get(columns[k]) if k in columns else None for k in _FLOW_KEYS))
        if entry:
            flows.append(entry)
    return _sorted_flows(flows)


def _int_or_none(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "-") else None
    except ValueError:
        return None


def flow_records(lines: Iterable[str], fields: list[str]) -> Iterator[dict]:
    """Parse space-separated flow-log records laid out per ``fields``.

    Yields one dict per record with: src, dst, srcport, dstport, protocol
    (IANA number as a string), action, packets, bytes, start, end,
    direction (None when the format has no flow-direction) and interface.

    ``src``/``dst`` prefer pkt-srcaddr/pkt-dstaddr (the ORIGINAL addresses)
    over srcaddr/dstaddr, which for traffic through a transit gateway or NAT
    gateway interface hold the intermediate hop's address. A "-" packet
    address falls back to the interface address. Header rows, short lines,
    and records with no action or no source (NODATA/SKIPDATA) are skipped.
    """
    idx = {f: i for i, f in enumerate(fields)}
    action_i = idx.get("action")
    if action_i is None or ("srcaddr" not in idx and "pkt-srcaddr" not in idx):
        return
    n = len(fields)

    def pick(parts: list[str], *names: str) -> str | None:
        for name in names:
            i = idx.get(name)
            if i is not None and parts[i] != "-":
                return parts[i]
        return None

    for line in lines:
        parts = line.split()
        if len(parts) < n:
            continue
        action = parts[action_i]
        # Also skips each file's header row: its 'action' column holds the
        # literal field name.
        if action not in ("ACCEPT", "REJECT"):
            continue
        src = pick(parts, "pkt-srcaddr", "srcaddr")
        if src is None:
            continue
        yield {
            "src": src,
            "dst": pick(parts, "pkt-dstaddr", "dstaddr"),
            "srcport": _int_or_none(pick(parts, "srcport")),
            "dstport": _int_or_none(pick(parts, "dstport")),
            "protocol": pick(parts, "protocol"),
            "action": action,
            "packets": _int_or_none(pick(parts, "packets")) or 0,
            "bytes": _int_or_none(pick(parts, "bytes")) or 0,
            "start": _int_or_none(pick(parts, "start")),
            "end": _int_or_none(pick(parts, "end")),
            "direction": pick(parts, "flow-direction"),
            "interface": pick(parts, "interface-id"),
        }


def ips_from_flow_log_lines(lines: Iterable[str], fields: list[str], accepted_only: bool = True) -> set[str]:
    """Extracts observed source addresses from space-separated flow-log
    records laid out per ``fields``. Prefers pkt-srcaddr (the ORIGINAL
    source) over srcaddr, which for traffic through a transit gateway or
    NAT gateway interface contains the intermediate hop's address."""
    wanted_action = "ACCEPT" if accepted_only else "REJECT"
    return {
        r["src"]
        for r in flow_records(lines, fields)
        if r["action"] == wanted_action and r["direction"] != "egress"
    }


def iter_s3_flow_log_lines(
    s3,
    bucket: str,
    prefix: str | None,
    start: dt.datetime,
    end: dt.datetime,
    allow_unreadable: int = 0,
    unread: list[str] | None = None,
) -> Iterator[tuple[dict, list[str]]]:
    """Yield (object summary, lines) for every flow-log object in the window.

    Objects are selected by LastModified. A body is decompressed when it is
    gzip or its key ends in ``.gz``. An object that cannot be read as text (the
    read fails, the gzip is damaged, the bytes are not UTF-8 or hold a NUL) is
    logged and skipped; if any object in the window failed, RuntimeError is
    raised after the last one, naming how many and the first, so nobody acts on
    a partial view. A Parquet object raises RuntimeError at once: its flows are
    not read here at all.

    ``allow_unreadable`` is the caller's explicit say-so to go on with up to
    that many objects unread (never a Parquet one). Their keys are then added
    to ``unread``, for the caller to record beside whatever it writes.
    """
    prefix = (prefix or "").rstrip("/")
    total = 0
    failed: list[str] = []
    why = ""
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["LastModified"] < start or obj["LastModified"] > end:
                continue
            total += 1
            try:
                body = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
                # gzip by its first bytes, since a key need not end in .gz; one that does and is not gzip is damaged
                if body[:2] == b"\x1f\x8b" or obj["Key"].endswith(".gz"):
                    body = gzip.decompress(body)
                parquet = body[:4] == b"PAR1"
                if b"\x00" in body and not parquet:  # valid UTF-8, and never in a flow log: zero-filled, or UTF-16
                    raise ValueError("it holds NUL bytes, so it is not flow-log text")
                lines = [] if parquet else body.decode("utf-8").splitlines()  # strict: binary is an error, not lines to skip
            except Exception as exc:  # noqa: BLE001 — broad on purpose, see docstring
                if not failed:
                    why = str(exc) or type(exc).__name__
                failed.append(obj["Key"])
                LOG.warning("failed to read s3://%s/%s: %s", bucket, obj["Key"], exc)
                continue
            if parquet:  # read as text it gave junk lines and no flows, which looked like no traffic
                raise RuntimeError(
                    f"s3://{bucket}/{obj['Key']} is a Parquet file, and flow logs are read here as text only. "
                    f"A Parquet flow log {PARQUET_READ_BY}. An --s3-prefix that leaves it out leaves out the traffic it logged."
                )
            yield obj, lines
    if len(failed) > allow_unreadable:
        raise RuntimeError(
            f"{len(failed)} of {total} S3 flow-log objects could not be read, the first "
            f"s3://{bucket}/{failed[0]} ({why}): refusing to act on a partial view. Check IAM, "
            "KMS and bucket policies, and replace any damaged object: removing a flow-log object "
            "removes the traffic it logged from the evidence. If it is not a flow log at all, give "
            "an --s3-prefix that leaves it out and no flow log with it."
            + (f" (--allow-unreadable {allow_unreadable} allows fewer.)" if allow_unreadable else "")
        )
    if failed:
        LOG.warning("going on without %d of %d S3 flow-log objects (--allow-unreadable %d): a source seen only "
                    "in them will look unused", len(failed), total, allow_unreadable)
        if unread is not None:
            unread.extend(failed)


def _tells_lost(fields: Sequence[str]) -> bool:
    return set(_LOST_FIELDS) <= set(fields)


def _note_interfaces(cfg: AnalyseConfig, lines: list[str], fields: list[str]) -> None:
    """Keep the interface of every record, NODATA and rejected ones too, and the intervals AWS lost records in."""
    if _tells_lost(fields):
        cfg.records_lost = cfg.records_lost or {}
        eni, status, *times = map(fields.index, _LOST_FIELDS)
        for p in (line.split() for line in lines if "SKIPDATA" in line):
            if len(p) >= len(fields) and p[status] == "SKIPDATA":
                _note_lost(cfg, p[eni], *(p[t] for t in times))
    if "interface-id" in fields:
        i = fields.index("interface-id")
        cfg.interfaces_logged.update(p[i] for p in map(str.split, lines) if len(p) > i and p[i].startswith("eni-"))


def _analyse_from_s3(cfg: AnalyseConfig, fields: list[str]) -> list[str]:
    if not cfg.s3_bucket:
        return []
    s3 = _client("s3", cfg.region)
    start, end = cfg.window()
    ips: set[str] = set()
    for _obj, lines in iter_s3_flow_log_lines(s3, cfg.s3_bucket, cfg.s3_prefix, start, end,
                                              cfg.allow_unreadable, cfg.unread_objects):
        ips |= ips_from_flow_log_lines(lines, fields, cfg.accepted_only)
        _note_interfaces(cfg, lines, fields)
    return sorted(ips)


def _analyse_flows_from_s3(cfg: AnalyseConfig, fields: list[str]) -> list[dict] | None:
    """S3 counterpart of _analyse_flows_from_cloudwatch."""
    if flow_keys_for(fields) is None:
        return None
    if not cfg.s3_bucket:
        return []
    return _sorted_flows(_s3_flows(cfg, fields))


def _s3_flows(cfg: AnalyseConfig, fields: list[str]) -> Iterator[dict]:
    """The flows of a bucket one at a time, as often as its log holds them: _sorted_flows keeps each once."""
    s3 = _client("s3", cfg.region)
    start, end = cfg.window()
    wanted_action = "ACCEPT" if cfg.accepted_only else "REJECT"
    for _obj, lines in iter_s3_flow_log_lines(s3, cfg.s3_bucket, cfg.s3_prefix, start, end,
                                              cfg.allow_unreadable, cfg.unread_objects):
        _note_interfaces(cfg, lines, fields)
        for r in flow_records(lines, fields):
            if r["action"] != wanted_action or r["direction"] == "egress":
                continue
            entry = _flow_entry(r["src"], r["dst"], r["dstport"], r["protocol"], r["interface"])
            if entry:
                yield entry


def preflight_flow_logs(cfg: AnalyseConfig) -> FlowLogCheck:
    """Verify the flow logs feeding cfg's destination and return the check.

    Logs every warning, and raises RuntimeError on a configuration that
    cannot answer the question (REJECT-only capture, no action or source
    field, mixed formats). Shared by ``analyse`` and ``sg_diagnose`` so both
    parse records with the configured log format rather than assuming one.
    """
    matched = _describe_matching_flow_logs(cfg.region, cfg.log_group, cfg.s3_bucket)
    if matched is None:
        check = FlowLogCheck(
            fields=list(DEFAULT_LOG_FORMAT_FIELDS),
            warnings=[
                "flow-log configuration could not be verified (add "
                "ec2:DescribeFlowLogs to the analysis role to enable this "
                "check) — assuming the DEFAULT log format. If these logs use "
                "a custom format the parsed columns WILL be wrong, and the "
                "default format records only the next-hop address (not the "
                "true source) for traffic through a transit gateway or NAT "
                "gateway."
            ],
            errors=[],
            verified=False,
        )
    else:
        check = check_flow_log_config(matched, cfg.accepted_only, traffic=cfg.traffic)

    for warning in check.warnings:
        LOG.warning("flow-log config: %s", warning)
    if check.errors:
        for error in check.errors:
            LOG.error("flow-log config: %s", error)
        raise RuntimeError(
            "flow-log configuration cannot support this analysis: "
            + "; ".join(check.errors)
        )
    return check


def _time_held(cfg: AnalyseConfig) -> tuple[dt.timedelta, str | None]:
    """How much of ``cfg``'s window its log group can hold, and a warning when that is not all of
    it or cannot be told. Not noticed: a flow log started later than its group, and what had expired before a
    retention was raised."""
    start, end = cfg.window()
    try:  # by prefix: a lookup by pattern leaves retentionInDays out. The exact name sorts first
        found = _client("logs", cfg.region).describe_log_groups(logGroupNamePrefix=cfg.log_group)["logGroups"]
        group = next((g for g in found if g["logGroupName"] == cfg.log_group), None)
        if group is None:
            raise LookupError(f"no log group {cfg.log_group}")
    except Exception as exc:  # noqa: BLE001 — any failure means "cannot tell": said, not fatal
        return dt.timedelta(days=cfg.days), (
            f"could not check how long {cfg.log_group} keeps its records (logs:DescribeLogGroups: {exc}): it may hold "
            f"fewer than {cfg.days} days")
    since = dt.datetime.fromtimestamp(group.get("creationTime", 0) / 1000, dt.timezone.utc)
    why = "it was created then"
    kept = group.get("retentionInDays")  # absent when it keeps them for good
    if kept and end - dt.timedelta(days=kept) > since:
        since, why = end - dt.timedelta(days=kept), f"it keeps {kept} days"
    if since <= start:
        return dt.timedelta(days=cfg.days), None
    held = end - since
    return held, (f"{cfg.log_group} can hold records from {since:%Y-%m-%d %H:%M} UTC only ({why}): {held.days} whole days "
                  f"of the {cfg.days} asked for. A rule used only before that looks unused to plan")


def _interfaces_with_records(cfg: AnalyseConfig) -> tuple[list[str] | None, str | None]:
    """The interfaces that wrote any record in ``cfg``'s window, NODATA too, or None and a warning when that cannot
    be told. Read from when each interface's log stream last got a record, as a query over records of every kind
    would be billed for scanning the log a second time. That time can lag by an hour or so, never run ahead."""
    since, found = cfg.window()[0].timestamp() * 1000, set()
    try:
        for page in _client("logs", cfg.region).get_paginator("describe_log_streams").paginate(
                logGroupName=cfg.log_group, orderBy="LastEventTime", descending=True):  # fmt: skip
            fresh = [s for s in page["logStreams"] if s.get("lastEventTimestamp", 0) >= since]
            found.update(m[0] for s in fresh if (m := re.match(r"eni-\w+", s["logStreamName"])))
            # the last written come first, so only older ones follow. One with no time is new, or was never written to
            if any(s.get("lastEventTimestamp", since) < since for s in page["logStreams"]):
                break
        if not found:
            raise LookupError("no log stream is named after an interface")
    except Exception as exc:  # noqa: BLE001 — any failure means "cannot tell": said, not fatal
        return None, (f"could not tell which interfaces wrote records to {cfg.log_group} (logs:DescribeLogStreams: "
                      f"{exc}): plan cannot hold back groups on stopped instances, which write none")
    return sorted(found), None


def _share_lost(cfg: AnalyseConfig, held: dt.timedelta) -> dict[str, float]:
    """The share of ``held``, what the log can hold of the window, in which AWS lost records, for each interface that lost
    any. Intervals overlap, so each second counts once. None is left out for its time: the window has moved on since the
    read, by as long as that took."""
    out = {}
    for eni, spans in sorted((cfg.records_lost or {}).items()):  # both ends counted: an interval of no length is a second
        seconds = sum(b - a + 1 for a, b in merge_port_ranges((a, max(a, b - 1)) for a, b in spans))
        out[eni] = min(1.0, round(seconds / max(1, held.total_seconds()), 6))
    return out


def run_analyse(cfg: AnalyseConfig) -> dict:
    if not cfg.log_group and not cfg.s3_bucket:
        raise ValueError("either --log-group or --s3-bucket is required")

    # Preflight: verify the flow logs feeding this destination can actually
    # answer "who talks to these instances" before writing any approved list.
    check = preflight_flow_logs(cfg)
    held, short = _time_held(cfg) if cfg.log_group else (dt.timedelta(days=cfg.days), None)
    logged, untold = _interfaces_with_records(cfg) if cfg.log_group else (None, None)
    for warning in filter(None, (short, untold)):
        LOG.warning("%s", warning)
        check.warnings.append(warning)

    # Record which destination (address and port) each source reached, so
    # plan can give each group only the sources that reached its interfaces.
    if cfg.log_group:
        flows = _analyse_flows_from_cloudwatch(cfg, check.fields, lost=_tells_lost(check.fields))
    else:
        flows = _analyse_flows_from_s3(cfg, check.fields)
    if flows is None:
        LOG.warning(
            "log format has no destination address or port, so approved.json "
            "will hold source IPs only and plan will grant every observed source "
            "inside a rule to every group carrying that rule (per rule, not per "
            "group). Add ${dstaddr} and ${dstport} (or ${pkt-dstaddr}) to the "
            "flow-log format for per-group plans."
        )
        if cfg.log_group:
            ips = _analyse_from_cloudwatch(cfg, check.fields)
        else:
            ips = _analyse_from_s3(cfg, check.fields)
    else:
        ips = sorted({f["src"] for f in flows})

    if not ips:
        raise RuntimeError(
            "no source IPs observed — refusing to write an empty approved list. "
            "Verify that flow logs are enabled and the analysis window contains traffic."
        )

    lost, told = _share_lost(cfg, held), []
    if lost:
        worst = max(lost, key=lost.get)
        told.append(f"AWS lost flow-log records (SKIPDATA) of {len(lost)} interface(s), the most of {worst}: in "
                    f"{lost[worst] * 100:.3g}% of the window. A rule used only then looks unused. plan holds back every group on "
                    f"an interface with {LOST_HELD:.0%} or more (records_lost in approved.json has each interface's share)")
    if cfg.lost_unread:
        told.append(f"{cfg.lost_unread} line(s) that may say when AWS lost flow-log records (SKIPDATA) could not be read and "
                    "are not in records_lost: a rule used only then looks unused to plan")
    if cfg.records_lost is None:
        told.append("records that AWS lost (SKIPDATA) cannot be told from this log, so a rule seen only in them looks "
                    f"unused to plan. The log format needs {', '.join(f'${{{f}}}' for f in _LOST_FIELDS)} and, in a log "
                    "group, a destination address and port")
    for warning in told:
        LOG.warning("%s", warning)
        check.warnings.append(warning)

    payload = {
        "schema": APPROVED_SCHEMA_V2 if flows is not None else APPROVED_SCHEMA_V1,
        "region": cfg.region,
        "days": held.days,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": "cloudwatch" if cfg.log_group else "s3",
        "flow_log_check": {
            "verified": check.verified,
            "fields": check.fields,
            "warnings": check.warnings,
            "resources": check.resources,
        },
        "ips": sorted(set(ips)),
    }
    if flows is not None:
        payload["flows"] = flows
    logged = logged or sorted(cfg.interfaces_logged)
    if logged:  # absent when not known: plan then holds back no group for it
        payload["interfaces_logged"] = sorted({*logged, *(f["interface"] for f in flows or [] if f["interface"])})
    if lost:
        payload["records_lost"] = lost
    if cfg.unread_objects:  # read with --allow-unreadable: plan and apply say so
        payload["unread_objects"] = sorted(cfg.unread_objects)
    with open(cfg.out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    LOG.info("wrote %d observed IPs (%d flows) to %s", len(payload["ips"]),
             len(payload.get("flows", [])), cfg.out_path)
    return payload


# --------------------------------------------------------------------------- #
# Plan
# --------------------------------------------------------------------------- #

def _eligible_rules6(sg: dict, own: Iterable[str], prefix_threshold: int) -> list[dict]:
    out = []
    for perm in sg.get("IpPermissions", []):
        for ip in perm.get("Ipv6Ranges", []):
            if rule_is_eligible6(ip.get("CidrIpv6"), own, prefix_threshold):
                out.append({"cidr": ip["CidrIpv6"], "protocol": perm.get("IpProtocol"),
                            "from_port": perm.get("FromPort"), "to_port": perm.get("ToPort"),
                            "description": ip.get("Description"), "v6": True})
    return out


def _eligible_rules(sg: dict, prefix_threshold: int) -> list[dict]:
    out = []
    for perm in sg.get("IpPermissions", []):
        proto = perm.get("IpProtocol")
        from_p = perm.get("FromPort")
        to_p = perm.get("ToPort")
        for ip in perm.get("IpRanges", []):
            if rule_is_eligible(ip.get("CidrIp"), prefix_threshold):
                out.append({
                    "cidr": ip["CidrIp"],
                    "protocol": proto,
                    "from_port": from_p,
                    "to_port": to_p,
                    "description": ip.get("Description"),
                })
    return out


def _all_rule_count(sg: dict) -> int:
    n = 0
    for perm in sg.get("IpPermissions", []):
        n += len(perm.get("IpRanges", []))
        n += len(perm.get("Ipv6Ranges", []))
        n += len(perm.get("UserIdGroupPairs", []))
        n += len(perm.get("PrefixListIds", []))
    return n


def _rule_cover(
    original: ipaddress.IPv4Network,
    ips: list[str],
    kmax: int,
    tolerance: float,
    min_prefix: int = DEFAULT_MIN_PREFIX,
) -> _Cover:
    """The cover of ``ips`` (all inside ``original``) that never leaves it.

    Layer-1 blocks that would grow past the original rule (by ``tolerance``
    or by the ``min_prefix`` floor) are clipped back to it, so a replacement
    can only ever narrow a rule.
    """
    xs = sorted({int(a) for a in _normalise_ips(ips)})
    return _Cover(_tolerance_blocks(xs, tolerance, within=original, min_prefix=min_prefix), kmax)


# Security-group protocol names -> the IANA numbers flow logs record.
_PROTOCOL_NUMBERS = {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58"}


def flow_matches_rule(flow: dict, protocol, from_port, to_port) -> bool:
    """Whether a rule (protocol, port range) would have admitted ``flow``.

    Protocol "-1" admits everything. Otherwise the flow's protocol must be
    the rule's, and for TCP and UDP its destination port must be inside the
    rule's range (for ICMP the rule's "ports" are type and code, which flow
    logs do not record, so only the protocol is compared). A flow with no
    protocol or no port recorded (an old or hand-edited approved.json) is
    not ruled out on that count. One with ``dstport_to`` went to some port
    from ``dstport`` to that one, which is not known (sg_review's list has
    this for the ports from EPHEMERAL up): any port of the rule will do.
    """
    proto = str(protocol).lower()
    if proto == "-1":
        return True
    wanted = _PROTOCOL_NUMBERS.get(proto, proto)
    if flow.get("protocol") is not None and str(flow["protocol"]) != wanted:
        return False
    port = flow.get("dstport")
    if wanted in ("6", "17") and port is not None and from_port is not None and to_port is not None:
        return int(from_port) <= int(flow.get("dstport_to") or port) and int(port) <= int(to_port)
    return True


MAX_PORT_RANGES = 8  # more ranges than this after narrowing a rule's ports: too many gaps, its ports are left
# ICMP an all-traffic rule narrowed to its TCP and UDP ports gets, when no ICMP was seen through it: none. Path MTU
# discovery's "fragmentation needed" rarely reaches a TCP service (Transit Gateway clamps MSS), and an all-traffic
# rule would have admitted and logged any ICMP. Set it to (("1", 3, 4),) to keep type 3 code 4 (ICMPv6 Packet Too
# Big for an IPv6 source in Remediate); (("1", -1, -1),) keeps all ICMP as before.
NARROWED_ICMP: tuple = ()


def narrow_ports(protocol, from_port, to_port, seen: Iterable) -> list[tuple[str, int, int]] | None:
    """The (protocol, from, to) a rule needs, from the (protocol, destination port) seen through it, or None to
    leave its protocol and ports as they are. Both planners use it: ``build_plan`` and the console's Remediate.

    TCP and UDP ports are merged into ranges, and the protocol comes back as its IANA number ("6", "17"). A
    protocol seen on a port from EPHEMERAL up keeps EPHEMERAL to the top of the rule as one range: a service
    may listen there (Windows dynamic RPC). Replies land there too, and a stateful group admits them without
    a rule, but the port alone cannot tell them apart: a client's own port is as high as the one a reply
    lands on, and the server-side ranges that would mark a reply (Windows dynamic RPC, 49152-65535) are the
    same as a Windows client's, and a record from a peer the host called may still open a new connection
    (an ALB to ECS dynamic host ports, active FTP). So every high port seen is kept. A TCP or UDP rule keeps
    its protocol and is narrowed inside its own range. An all-traffic rule ("-1") becomes ranges for each protocol seen, plus
    NARROWED_ICMP (none by default), but only when everything seen through it is TCP or UDP with a port:
    ICMP or any other protocol, or a record with no protocol or port, leaves it all traffic (narrowed by
    source only). None too for any other protocol, a rule of one port, no port seen below EPHEMERAL, more
    than MAX_PORT_RANGES ranges, or no saving.
    """
    proto = _PROTOCOL_NUMBERS.get(str(protocol).lower(), str(protocol).lower())
    if proto == "-1":
        lo, hi = 0, 65535
    elif proto in ("6", "17") and from_port is not None and to_port is not None and int(to_port) > int(from_port):
        lo, hi = int(from_port), int(to_port)
    else:
        return None
    ports: dict[str, set] = {}
    high: set = set()  # protocols seen from EPHEMERAL up
    for p, port in seen:
        p = None if p is None else _PROTOCOL_NUMBERS.get(str(p).lower(), str(p).lower())
        if proto != "-1" and p is not None and p != proto:
            continue  # another protocol: not through this rule
        if p not in ("6", "17") or port is None:
            return None  # ICMP or another protocol through an all-traffic rule, or nothing recorded to narrow to
        if lo <= int(port) <= hi and int(port) < EPHEMERAL:
            ports.setdefault(p, set()).add(int(port))
        elif EPHEMERAL <= int(port) <= hi:
            high.add(p)
    if not ports:
        return None  # nothing below EPHEMERAL: replies alone say nothing about what the rule is for
    out: list[tuple[str, int, int]] = []
    for p in sorted(set(ports) | high, key=int):
        spans = [(port, port) for port in sorted(ports.get(p, ()))] + ([(EPHEMERAL, hi)] if p in high else [])
        for a, b in spans:
            if out and out[-1][0] == p and a == out[-1][2] + 1:
                out[-1] = (p, out[-1][1], b)
            else:
                out.append((p, a, b))
    if len(out) > MAX_PORT_RANGES:
        return None
    if proto != "-1" and sum(b - a + 1 for _p, a, b in out) >= hi - lo + 1:
        return None  # every port of the rule: nothing to take away
    return out + list(NARROWED_ICMP) if proto == "-1" else out


_narrow_ports = narrow_ports  # build_plan's narrow_ports argument hides the function


class InterfaceIndex:
    """Which network interface received a packet, from DescribeNetworkInterfaces.

    ``resolve(dst, iface)`` returns (interface, status):

    * ``ok``         the interface that owns ``dst``;
    * ``not-owner``  the flow record was logged by ``iface`` but ``iface``
                     does not own ``dst``: it is the SENDING side's copy of
                     the connection (an egress record in a format without
                     flow-direction) and says nothing about who received it;
    * ``unknown``    no interface owns ``dst`` (deleted, another account),
                     or the record was logged by an ``iface`` that is not
                     in the region now (deleted, or another account's):
                     whoever holds ``dst`` here may not have received
                     that packet;
    * ``ambiguous``  no ``iface`` was recorded and interfaces in more than
                     one VPC use the address (VPCs with overlapping ranges).

    With an interface id the answer is exact even across overlapping VPCs.
    Delegated /28 prefixes (EKS prefix mode) count as owned addresses.
    """

    def __init__(self, interfaces: Iterable[dict]):
        self.by_id: dict[str, dict] = {}
        self._by_ip: dict[str, list[dict]] = {}
        self._prefixes: list[tuple[ipaddress.IPv4Network, dict]] = []
        for eni in interfaces:
            if eni.get("NetworkInterfaceId"):
                self.by_id[eni["NetworkInterfaceId"]] = eni
            for ip in self._ips(eni):
                self._by_ip.setdefault(ip, []).append(eni)
            for pfx in eni.get("Ipv4Prefixes", []) + eni.get("Ipv6Prefixes", []):
                try:
                    self._prefixes.append((ipaddress.ip_network(pfx.get("Ipv4Prefix") or pfx["Ipv6Prefix"]), eni))
                except (KeyError, ValueError):
                    continue

    @staticmethod
    def _ips(eni: dict) -> set[str]:
        ips = {eni.get("PrivateIpAddress")}
        ips |= {pa.get("PrivateIpAddress") for pa in eni.get("PrivateIpAddresses", [])}
        ips |= {str(ipaddress.ip_address(a["Ipv6Address"])) for a in eni.get("Ipv6Addresses", [])
                if a.get("Ipv6Address")}  # fmt: skip
        return ips - {None}

    def owners(self, ip: str | None) -> list[dict]:
        """Every interface owning ``ip`` (exact addresses first, then prefixes)."""
        if not ip:
            return []
        if ip in self._by_ip:
            return list(self._by_ip[ip])
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return []
        if addr.version == 6 and str(addr) in self._by_ip:  # flow logs may write it uncompressed
            return list(self._by_ip[str(addr)])
        return [eni for net, eni in self._prefixes if addr in net]

    def owns(self, eni: dict, ip: str) -> bool:
        return any(o is eni for o in self.owners(ip))

    def resolve(self, dst: str | None, iface: str | None = None,
                prefer_vpc: str | None = None) -> tuple[dict | None, str]:
        if iface and iface != "-":  # "-" is how a record says it has no interface id
            eni = self.by_id.get(iface)
            if eni is None:  # deleted since: its address may have gone to another interface, which did not get this
                return None, "unknown"
            return (eni, "ok") if dst and self.owns(eni, dst) else (None, "not-owner")
        owners = self.owners(dst)
        if not owners:
            return None, "unknown"
        vpcs = {o.get("VpcId") for o in owners}
        if len(vpcs) > 1:
            in_vpc = [o for o in owners if o.get("VpcId") == prefer_vpc] if prefer_vpc else []
            if not in_vpc:
                return None, "ambiguous"
            owners = in_vpc
        return owners[0], "ok"

    @staticmethod
    def groups(eni: dict | None) -> set[str]:
        return {g["GroupId"] for g in (eni or {}).get("Groups", []) if g.get("GroupId")}


def describe_groups(ec2, group_ids: Iterable[str]) -> dict[str, dict]:
    """{group id: group} for the ids that exist. DescribeSecurityGroups fails
    the whole call on one unknown id (a typo, a group owned by another
    account), so a failed chunk is retried one id at a time and the missing
    ids are simply absent."""
    found: dict[str, dict] = {}
    ids = list(dict.fromkeys(g for g in group_ids if g))
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        try:
            for sg in ec2.describe_security_groups(GroupIds=chunk)["SecurityGroups"]:
                found[sg["GroupId"]] = sg
        except botocore.exceptions.ClientError:
            for gid in chunk:
                try:
                    for sg in ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"]:
                        found[sg["GroupId"]] = sg
                except botocore.exceptions.ClientError as exc:
                    LOG.warning("%s: %s", gid, exc)
    return found


# DescribeNetworkInterfaces' InterfaceType of a gateway's own interfaces, which carry no security group: a flow record
# to one is a hop through the gateway that no group's rule decided. NAT is in both spellings: the API returns
# nat_gateway, the SDKs' service model (botocore's too) says natGateway. Any other type, or none, is not a gateway:
# its record is kept per rule, the safe side. That includes a Network Load Balancer without groups, a hop too (its
# targets log their own copies), left out on purpose: kept wider rather than guessed narrower, until decided.
GATEWAY_INTERFACE_TYPES = frozenset({"transit_gateway", "nat_gateway", "natGateway", "gateway_load_balancer",
                                     "gateway_load_balancer_endpoint"})


def _attribute_flows(
    approved_ips: list[str],
    flows: list[dict] | None,
    interfaces: list[dict] | None,
) -> tuple[dict[str, list[dict]], list[dict], dict]:
    """Split the evidence into flows per group and flows for every group.

    Returns (by_group, everywhere, report). A flow whose destination is an
    interface we know goes to that interface's groups only; when the flow
    records the interface that logged it, that interface decides (exact
    where VPCs reuse addresses), and a record logged by the sending side
    is dropped. So is a record to a gateway's interface here, which carries
    no security group (a transit gateway attachment, a NAT gateway, a
    Gateway Load Balancer or its endpoint, by InterfaceType:
    GATEWAY_INTERFACE_TYPES): no group's rule decided that packet
    (``gateway_hop_records_ignored``). A record to any other interface here
    with no group (a load balancer without groups, an interface whose
    groups were not read) is unattributed, as below.
    Everything else goes to ``everywhere`` and is treated as
    before per-group evidence existed, i.e. it counts for every group whose
    rule admits it:

    * no ``flows`` at all (an approved/v1 file): every source;
    * a flow whose destination matches no interface in the region (the
      interface was deleted or replaced, as Fargate tasks and autoscaled
      instances are, or the address is in another account), or that was
      logged by an interface not in the region now (deleted, or another
      account's), even when an interface here holds the address. That
      includes the sending side's copy from such a sender, in a format
      without flow-direction: nothing tells it from the copy of a deleted
      receiver, so it is kept too;
    * a flow with no interface id whose address interfaces in several VPCs
      use (``ambiguous_destinations``);
    * a flow to an interface here that carries no security group and is
      not a gateway's (listed in ``unattributed_destinations``);
    * an address in ``ips`` that no flow mentions (added by hand or by
      sg_diagnose).

    Unattributed evidence keeps access rather than cutting it: without it,
    a service whose interfaces were replaced during the window would lose
    every source that only reached the old ones. ``report`` lists it.
    """
    if flows is None:
        return {}, [{"src": ip} for ip in approved_ips], {"attribution": "per-rule"}

    index = InterfaceIndex(interfaces or [])
    by_group: dict[str, list[dict]] = {}
    everywhere: list[dict] = []
    unknown_dst: set[str] = set()
    ambiguous: set[str] = set()
    missing: set[str] = set()
    sender_side = gateway_hops = 0
    for f in flows:
        eni, status = index.resolve(f.get("dst"), f.get("interface"))
        if status == "not-owner":
            sender_side += 1
            continue
        gids = index.groups(eni)
        if status == "ok" and not gids and (eni or {}).get("InterfaceType") in GATEWAY_INTERFACE_TYPES:
            gateway_hops += 1
            continue
        if status != "ok" or not gids:
            everywhere.append(f)
            (ambiguous if status == "ambiguous" else unknown_dst).add(f.get("dst") or "-")
            if status == "unknown" and index.owners(f.get("dst")):  # held here, so only the logging interface is missing
                missing.add(f["dst"])
            continue
        for gid in gids:
            by_group.setdefault(gid, []).append(f)

    in_flows = {f["src"] for f in flows}
    extra = sorted(set(approved_ips) - in_flows)
    everywhere.extend({"src": ip} for ip in extra)
    report = {
        "attribution": "per-group",
        "unattributed_destinations": sorted(unknown_dst),
        "logged_by_missing_interface": sorted(missing),
        "ambiguous_destinations": sorted(ambiguous),
        "sources_without_flows": extra,
        "sender_side_records_ignored": sender_side,
        "gateway_hop_records_ignored": gateway_hops,
    }
    return by_group, everywhere, report


def warn_unread(doc: dict, what: str) -> list[str]:
    """The S3 flow-log objects ``doc`` (an approved.json or a plan) was built without, said out loud."""
    unread = doc.get("unread_objects") or []
    if unread:
        LOG.warning("%s was built without %d S3 flow-log object(s) that could not be read (analyse "
                    "--allow-unreadable): a source seen only in them looks unused here, and its rule may be "
                    "narrowed away. The first: %s. See unread_objects.", what, len(unread), unread[0])
    return unread


def groups_outside_flow_log_coverage(
    sgs: list[dict],
    interfaces: list[dict],
    resources: list[str] | None,
) -> dict[str, str]:
    """Groups the analysed flow logs cannot see, as {group id: reason}.

    ``resources`` are the ResourceIds of the flow logs that fed approved.json
    (vpc-, subnet- or eni-). A group with no flow log on its traffic has no
    evidence, and planning it would revoke every eligible rule: so a group is
    covered only when its VPC is, or when every interface carrying it sits in
    a covered subnet or is itself covered. ``resources`` None (not recorded,
    e.g. logs delivered from another account) checks nothing.
    """
    if resources is None:
        return {}
    covered = set(resources)
    enis_by_group: dict[str, list[dict]] = {}
    for eni in interfaces:
        for g in eni.get("Groups", []):
            if g.get("GroupId"):
                enis_by_group.setdefault(g["GroupId"], []).append(eni)
    out = {}
    for sg in sgs:
        if sg.get("VpcId") in covered:
            continue
        enis = enis_by_group.get(sg["GroupId"], [])
        if enis and all(e.get("SubnetId") in covered or e.get("NetworkInterfaceId") in covered
                        for e in enis):
            continue
        out[sg["GroupId"]] = (
            f"no analysed flow log covers {sg.get('VpcId') or 'its VPC'} or every interface "
            "carrying this group, so there is no evidence for its rules"
        )
    return out


def privatelink_provider_groups(
    interfaces: list[dict],
    service_configs: list[dict] | None,
    load_balancers: list[dict] | None,
) -> dict[str, str]:
    """Groups on Network Load Balancers behind PrivateLink endpoint services,
    as {group id: reason}.

    Flow logs do not record traffic between an interface endpoint and the
    NLB it reaches, and when the NLB enforces its inbound rules on
    PrivateLink traffic they are evaluated against the CONSUMER's private
    address, in another VPC or account. No flow log in this account can
    show those sources, so tightening the NLB's group would cut off every
    consumer. Such groups are never planned.

    ``service_configs`` is DescribeVpcEndpointServiceConfigurations output
    (None when the call failed: then every group on any NLB interface is
    held back, since none can be cleared). ``load_balancers`` is elbv2
    DescribeLoadBalancers output for those NLBs (None when unavailable: the
    groups are then read from the NLB interfaces and enforcement is assumed,
    which is the AWS default). An NLB with enforcement "off" does not apply
    its rules to PrivateLink traffic, so its groups are planned as usual.
    """
    out: dict[str, str] = {}
    nlb_enis = [e for e in interfaces if e.get("InterfaceType") == "network_load_balancer"]
    if service_configs is None:
        for eni in nlb_enis:
            for g in eni.get("Groups", []):
                out[g["GroupId"]] = (
                    f"carried by load balancer interface {eni.get('NetworkInterfaceId', '?')}, and "
                    "endpoint services could not be listed (ec2:DescribeVpcEndpointServiceConfigurations), "
                    "so it may serve PrivateLink consumers that flow logs cannot show"
                )
        return out
    lbs = {lb.get("LoadBalancerArn"): lb for lb in (load_balancers or [])}
    for svc in service_configs:
        for arn in svc.get("NetworkLoadBalancerArns", []):
            lb = lbs.get(arn)
            if lb is not None:
                if str(lb.get("EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic", "on")).lower() == "off":
                    continue
                gids = set(lb.get("SecurityGroups", []))
            else:
                # ENI description is "ELB net/<name>/<id>"; the ARN ends ":loadbalancer/net/<name>/<id>".
                suffix = arn.split(":loadbalancer/", 1)[-1]
                gids = {g["GroupId"] for e in nlb_enis if e.get("Description") == f"ELB {suffix}"
                        for g in e.get("Groups", [])}
            for gid in gids:
                out[gid] = (
                    f"on NLB {arn.rsplit('/', 2)[-2] if '/' in arn else arn} behind PrivateLink endpoint "
                    f"service {svc.get('ServiceId', '?')}: flow logs do not record endpoint-to-NLB "
                    "traffic and its inbound rules see the consumers' own addresses, so there is no "
                    "evidence for them"
                )
    return out


REPLIES_ONLY_REASON = ("only approved scanners and replies to this group's own connections reached it: no client "
                       "was seen, and a port alone cannot tell a reply from a client of a service on a high port")
NO_INTERFACE_REASON = ("on no network interface: no traffic can reach it, so the flow log says nothing about "
                       "its rules")
UNATTACHED_REASON = ("only on network interfaces attached to nothing (available), with no flow tied to them: none can "
                     "reach it now, and none seen is not evidence that its rules are unused")
SILENT_REASON = ("only on network interfaces with no flow-log record at all in the window, not even NODATA (a stopped "
                 "instance writes none; one created since is not in the window: run analyse again): none seen is not "
                 "evidence that its rules are unused")
LOST_HELD = 0.01  # the share of the window from which a group is held back (docs/org-scale-evidence.md)
LOST_REASON = (f"AWS lost flow-log records (SKIPDATA) of one of its network interfaces in {LOST_HELD:.0%} of the window "
               "or more: none seen is not evidence that its rules are unused")


def _permission(proto, from_port, to_port, ranges: list[dict], ranges6: list[dict] | None = None) -> dict:
    """An IpPermissions entry. Rules for all protocols ("-1") have no ports,
    and the EC2 API rejects FromPort/ToPort of None, so absent ports are left
    out rather than sent as null. ``ranges6`` are IPv6 ({"CidrIpv6": …})."""
    perm: dict = {"IpProtocol": proto}
    if from_port is not None:
        perm["FromPort"] = from_port
    if to_port is not None:
        perm["ToPort"] = to_port
    if ranges or not ranges6:
        perm["IpRanges"] = ranges
    if ranges6:
        perm["Ipv6Ranges"] = ranges6
    return perm


def _clean_permissions(perms: list[dict]) -> list[dict]:
    """Drop null ports from plans and manifests written before _permission."""
    return [{k: v for k, v in p.items() if not (k in ("FromPort", "ToPort") and v is None)}
            for p in perms]


def _untouched_ranges6(sg: dict, own: Iterable[str], prefix_threshold: int) -> dict[tuple, list[ipaddress.IPv6Network]]:
    """IPv6 ranges plan leaves alone, per (protocol, from, to)."""
    out: dict[tuple, list[ipaddress.IPv6Network]] = {}
    for perm in sg.get("IpPermissions", []):
        key = (perm.get("IpProtocol"), perm.get("FromPort"), perm.get("ToPort"))
        for ip in perm.get("Ipv6Ranges", []):
            cidr = ip.get("CidrIpv6")
            if not cidr or rule_is_eligible6(cidr, own, prefix_threshold):
                continue
            try:
                out.setdefault(key, []).append(ipaddress.IPv6Network(cidr, strict=False))
            except ValueError:
                continue
    return out


def _untouched_ranges(sg: dict, prefix_threshold: int) -> dict[tuple, list[ipaddress.IPv4Network]]:
    """IPv4 ranges plan leaves alone, per (protocol, from, to)."""
    out: dict[tuple, list[ipaddress.IPv4Network]] = {}
    for perm in sg.get("IpPermissions", []):
        key = (perm.get("IpProtocol"), perm.get("FromPort"), perm.get("ToPort"))
        for ip in perm.get("IpRanges", []):
            cidr = ip.get("CidrIp")
            if not cidr or rule_is_eligible(cidr, prefix_threshold):
                continue
            try:
                out.setdefault(key, []).append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue
    return out


def build_plan(
    sgs: list[dict],
    approved_ips: list[str],
    *,
    flows: list[dict] | None = None,
    interfaces: list[dict] | None = None,
    max_rules: int = DEFAULT_MAX_RULES,
    tolerance: float = DEFAULT_TOLERANCE,
    prefix_threshold: int = DEFAULT_PREFIX_THRESHOLD,
    region: str | None = None,
    skip: dict[str, str] | None = None,
    own_v6: Iterable[str] = (),
    v6_prefix_threshold: int = DEFAULT_V6_PREFIX_THRESHOLD,
    narrow_ports: bool = True,
    min_prefix: int = DEFAULT_MIN_PREFIX,
    scanners: Iterable[str] = (),
    logged: Iterable[str] | None = None,
    lost: dict[str, float] | None = None,
) -> dict:
    """Plan replacements for every eligible rule, scoped to that rule.

    Each eligible rule is rebuilt only from the observed RFC 1918 addresses
    that fall inside its own CIDR, and the result never extends past that
    CIDR. A replacement can therefore narrow a rule but never grant a
    source the rule did not already allow, and public addresses in the
    approved list can never reach a private rule. A rule with no observed
    traffic is revoked with no replacement and listed under
    ``removed_without_evidence`` so the reviewer sees it.

    With ``flows`` (approved/v2) and ``interfaces`` (DescribeNetworkInterfaces
    output), a group's rule is rebuilt only from sources that reached an
    interface carrying that group, on a protocol and port the rule admits;
    see _attribute_flows for evidence that cannot be tied to an interface.
    Without ``flows`` every source inside a rule counts for every group
    carrying it (per rule, not per group).

    Groups in ``skip`` ({group id: reason}) are not planned and are listed
    under ``skipped_groups``. So is a group that no interface in
    ``interfaces`` carries (launch templates, groups scaled to zero, standby):
    nothing could reach it, so no traffic is not evidence that its rules are
    unused. The same goes for a group whose interfaces are all attached to
    nothing (Status ``available``) and saw no traffic in ``flows``. With
    ``logged`` (the ids of the interfaces that wrote any flow-log record,
    NODATA too: approved.json's ``interfaces_logged``), so is a group none of
    whose attached interfaces is in it, as a stopped instance's is not,
    whatever flows were added for it since. Traffic logged by an interface that is
    gone does not count as theirs, even to an address they hold now. With ``lost``
    ({interface id: share of the window, 0 to 1, in which AWS lost records of it}:
    approved.json's ``records_lost``), so is a group with an interface at
    LOST_HELD or more; one with less is planned, and its entry has
    the largest share under ``records_lost``. Without
    ``interfaces`` none of this can be known and no group is held back for it.

    ``min_prefix`` is the narrowest IPv4 replacement to write: a source is
    granted as its /``min_prefix`` block (still inside the original rule, and
    still within the rule budget) rather than a /32 that breaks when the
    client gets a new address. The default, 32, changes nothing. IPv6 is
    never floored (its replacements are whole /64s already), but it shares
    the group's budget, so a floor can leave it fewer rules on a tight one.

    With a floor, a rule whose replacement is the rule itself (a floor as
    wide as the rule, or blocks that merge back into it; IPv6 rules too) is
    left out of the plan: revoking it and writing it again would only drop
    its description, and a change request made from such a plan would keep
    the removal alone. The same holds, floor or not, for a rule that
    another rule's replacements, narrowed to its protocol and ports, come to
    exactly.

    A group whose only evidence for its eligible rules, among the flows that
    reached its own interfaces, is replies (to ports from EPHEMERAL up: the
    host opened those connections, and security groups admit replies
    whatever the rules say) or sources in ``scanners`` (approved scanner
    IPv4 ranges, each inside an RFC 1918 block as ``plan --scanner`` asks:
    anything else raises ValueError) is held back in ``skipped_groups``
    rather than narrowed to those sources as if they were clients. A port alone cannot tell a reply
    from a client of a service that really listens on a high port, so such a
    service is held back too, which is the safe side. approved.json flows
    carry no srcport or tcp-flags, so the port is the only reply signal here.

    A replacement already covered by a rule the
    plan leaves in place (same protocol and ports) is dropped: it adds
    nothing, and authorising a duplicate fails after the revoke has run.

    Ports are narrowed as well as sources (narrow_ports, which the console's
    Remediate uses too): an IPv4 TCP or UDP rule's replacements get only the
    ports seen through it, and an all-traffic rule's get the TCP and UDP
    ports seen, one rule per protocol and range (and NARROWED_ICMP, none by default); a port seen
    from EPHEMERAL up keeps EPHEMERAL to the top as one range. An all-traffic rule through which ICMP or any other protocol was
    seen, or a record with no protocol or port (an approved/v1 file, an
    address added by hand), stays all traffic, narrowed by source only, as
    does a rule with more than MAX_PORT_RANGES ranges of ports seen. Every
    replacement gets the ports seen through the rule it replaces, from any of
    its sources but an approved scanner. When that would take the group past
    its budget and narrowing by source only needs fewer rules, the whole group
    is narrowed by source only and ``ports_kept`` says why. IPv6 rules keep
    their protocol and ports.

    IPv6 rules are planned the same way when they are wider than a /64 and
    unique local or inside ``own_v6`` (the account's VPC IPv6 ranges; see
    rule_is_eligible6). Their sources are kept by /64 (V6_SUBNET).

    ``narrow_ports`` False narrows sources only: each replacement keeps its
    rule's protocol and ports, as plan did before it narrowed ports (#96;
    plan --no-narrow-ports).
    """
    if type(min_prefix) is not int or not 1 <= min_prefix <= 32:
        raise ValueError(f"min_prefix must be a whole IPv4 prefix length, 1 to 32, not {min_prefix!r}")
    skip = dict(skip or {})
    scanner_nets = []
    for c in scanners:  # checked as plan --scanner checks them: a range outside RFC 1918 would hold back nothing
        try:
            scanner_nets.append(ipaddress.IPv4Network(_scanner_cidr(c)))
        except argparse.ArgumentTypeError as exc:
            raise ValueError(f"scanners: {c!r} {exc}") from None
    if interfaces is not None:
        carried = {g.get("GroupId") for eni in interfaces for g in eni.get("Groups", [])}
        for sg in sgs:
            if sg["GroupId"] not in carried:
                skip.setdefault(sg["GroupId"], NO_INTERFACE_REASON)
    skipped: list[dict] = []
    own_v6 = list(own_v6)
    by_group, everywhere, attribution = _attribute_flows(
        [str(a) for a in _normalise_ips(approved_ips)] + [str(a) for a in _normalise_ips6(approved_ips)],
        flows, interfaces)
    share_lost: dict[str, float] = {}  # group -> the most that one of its interfaces lost
    if interfaces is not None:
        logged = None if logged is None else set(logged)
        attached, wrote = set(), set()
        for eni in interfaces:
            gids = {g.get("GroupId") for g in eni.get("Groups", [])}
            if share := (lost or {}).get(eni.get("NetworkInterfaceId")):  # one detached since logged traffic before
                share_lost.update({gid: max(share, share_lost.get(gid, 0)) for gid in gids})
            if eni.get("Status") != "available":
                attached |= gids
                if logged is None or eni.get("NetworkInterfaceId") in logged:
                    wrote |= gids
        for gid in (sg["GroupId"] for sg in sgs):
            if gid not in attached:
                if not by_group.get(gid):  # one detached since its traffic was logged has evidence, and is planned on it
                    skip.setdefault(gid, UNATTACHED_REASON)
            elif gid not in wrote:  # a flow tied to it was added by hand or by sg_diagnose: no word on its other rules
                skip.setdefault(gid, SILENT_REASON)
            if share_lost.get(gid, 0) >= LOST_HELD:
                skip.setdefault(gid, LOST_REASON)

    private_cache: dict[str, ipaddress.IPv4Address | None] = {}

    def _private(ip: str) -> ipaddress.IPv4Address | None:
        if ip not in private_cache:
            addrs = _normalise_ips([ip])
            private_cache[ip] = addrs[0] if addrs and any(addrs[0] in b for b in RFC1918_BLOCKS) else None
        return private_cache[ip]

    v6_cache: dict[str, ipaddress.IPv6Address | None] = {}

    def _v6(ip: str) -> ipaddress.IPv6Address | None:
        if ip not in v6_cache:
            addrs = _normalise_ips6([ip])
            v6_cache[ip] = addrs[0] if addrs else None
        return v6_cache[ip]

    def _reply_or_scanner(f: dict) -> bool:
        port, src = f.get("dstport"), _private(f["src"])
        return (port is not None and port >= EPHEMERAL) or (src is not None and any(src in n for n in scanner_nets))

    def _by_port(rows: list[dict]) -> dict[tuple, set[str]]:
        """{(protocol, destination port, last port it can have been): sources}: all the planning below reads of a flow. A
        rule admits a protocol and port or does not (flow_matches_rule), so it is asked once for each, not once for each flow."""
        out: dict[tuple, set[str]] = {}
        for f in rows:
            out.setdefault((f.get("protocol"), f.get("dstport"), f.get("dstport_to")), set()).add(f["src"])
        return out

    def _admitted(seen: dict[tuple, set[str]], key: tuple) -> list[tuple]:
        return [(at, srcs) for at, srcs in seen.items()
                if flow_matches_rule({"protocol": at[0], "dstport": at[1], "dstport_to": at[2]}, *key)]

    every = _by_port(everywhere)  # these count for every group, so they are gathered once
    plan_groups = []
    for sg in sgs:
        eligible = _eligible_rules(sg, prefix_threshold)
        eligible6 = _eligible_rules6(sg, own_v6, v6_prefix_threshold)
        if not eligible and not eligible6:
            continue
        if sg["GroupId"] in skip:
            skipped.append({"group_id": sg["GroupId"], "group_name": sg.get("GroupName"),
                            "reason": skip[sg["GroupId"]]})
            LOG.warning("%s: not planned: %s", sg["GroupId"], skip[sg["GroupId"]])
            continue
        kept = _untouched_ranges(sg, prefix_threshold)
        kept6 = _untouched_ranges6(sg, own_v6, v6_prefix_threshold)
        revokes_per_proto_port: dict[tuple, list[dict]] = {}
        for r in eligible + eligible6:
            key = (r["protocol"], r["from_port"], r["to_port"])
            revokes_per_proto_port.setdefault(key, []).append(r)

        # Per-group budget = max_rules - (rules NOT being touched).
        existing_total = _all_rule_count(sg)
        untouched = existing_total - len(eligible) - len(eligible6)
        budget = max(1, max_rules - untouched)

        # One unit per eligible rule: the observed private sources inside it
        # that reached this group (or cannot be tied to any interface) on a
        # protocol and port the rule admits.
        tied = _by_port(by_group.get(sg["GroupId"], []))
        units = []
        reached = client = False  # did a flow to the group's own interfaces count for an eligible rule, and was one a client's
        ports_wanted: dict[tuple, list[tuple]] = {}  # (key, IPv4 rule) -> the narrower keys its replacements get
        for key, rules in revokes_per_proto_port.items():
            own = _admitted(tied, key)
            matching = own + _admitted(every, key)
            for r in rules:
                net = ipaddress.ip_network(r["cidr"], strict=False)
                pick = _v6 if net.version == 6 else _private
                inside = sorted({a for _at, srcs in matching for a in map(pick, srcs)
                                 if a is not None and a in net})
                units.append((key, net, [str(a) for a in inside]))
                if net.version == 4 and narrow_ports:  # the ports seen through it; an approved scanner's are no client's
                    seen = [at[:2] for at, srcs in matching
                            if any(a is not None and a in net and not any(a in n for n in scanner_nets)
                                   for a in map(_private, srcs))]
                    narrowed = _narrow_ports(*key, seen) if seen else None
                    if narrowed:
                        ports_wanted[(key, net)] = [({"6": "tcp", "17": "udp", "1": "icmp"}[p], a, b) for p, a, b in narrowed]
                for s, port in () if client else ((s, at[1]) for at, srcs in own for s in srcs):
                    if (a := pick(s)) is not None and a in net:  # kept as two answers: a busy group has millions of these
                        reached, client = True, not _reply_or_scanner({"src": s, "dstport": port})
                        if client:
                            break
        if reached and not client:
            skipped.append({"group_id": sg["GroupId"], "group_name": sg.get("GroupName"), "reason": REPLIES_ONLY_REASON})
            LOG.warning("%s: not planned: %s", sg["GroupId"], REPLIES_ONLY_REASON)
            continue

        # Share the budget so the group as a whole grants the fewest
        # addresses nobody was seen using: each rule's cover says what every
        # extra slot would save, and _split_budget picks the best split.
        # Ports: each eligible IPv4 rule's replacements get the TCP and UDP ports seen through it (narrow_ports),
        # one rule per source block and port range. When that comes to more rules than the budget and source only
        # needs fewer, the group is narrowed by source only, as before, and the plan says so.
        counts: list[int] = []  # rules each pass needs: with ports, by source only, with ports again
        for narrow in (ports_wanted, {}, ports_wanted):
            covers = [(_rule_cover6(net, ips, budget, tolerance) if net.version == 6
                       else _rule_cover(net, ips, budget, tolerance, min_prefix)) if ips else None
                      for _key, net, ips in units]
            live = [c for c in covers if c is not None]
            shares = iter(_split_budget([c.cost for c in live], [len(c.curve) - 1 for c in live], budget))

            authorised_by_key: dict[tuple, list[ipaddress.IPv4Network]] = {}
            authorised6_by_key: dict[tuple, list[ipaddress.IPv6Network]] = {}
            removed: list[dict] = []
            stays: set[tuple] = set()  # (key, rule) left as it is: with a floor, a rule whose replacement is itself
            for (key, net, ips), cover in zip(units, covers):
                if cover is None:
                    removed.append({
                        "cidr": str(net),
                        "protocol": key[0],
                        "from_port": key[1],
                        "to_port": key[2],
                    })
                    continue
                blocks = cover.blocks(next(shares))
                if min_prefix < 32 and (key, net) not in narrow and list(ipaddress.collapse_addresses(blocks)) == [net]:
                    stays.add((key, net))  # decided per rule, before the blocks of neighbouring rules merge
                    continue
                if net.version == 6:
                    authorised6_by_key.setdefault(key, []).extend(
                        n for n in blocks if not any(n.subnet_of(k) for k in kept6.get(key, [])))
                    continue
                for nk in narrow.get((key, net), [key]):  # the ports seen (narrow_ports), or the rule's own
                    authorised_by_key.setdefault(nk, []).extend(
                        n for n in blocks if not any(n.subnet_of(k) for k in kept.get(nk, [])))

            authorise_perms: list[dict] = []
            ported = {nk for nks in narrow.values() for nk in nks}  # keys port narrowing wrote to
            for key in dict.fromkeys(list(authorised_by_key) + list(authorised6_by_key)):
                proto, from_p, to_p = key
                nets, nets6 = authorised_by_key.get(key, []), authorised6_by_key.get(key, [])
                if not nets and not nets6:
                    continue
                merged = sorted(
                    ipaddress.collapse_addresses(nets),
                    key=lambda n: (int(n.network_address), n.prefixlen),
                )
                merged6 = sorted(ipaddress.collapse_addresses(nets6), key=lambda n: (int(n.network_address), n.prefixlen))
                if min_prefix < 32 or key in ported:
                    # Another rule's blocks can come to exactly a rule being revoked: that rule stays too. And nothing
                    # is written inside a rule that stays, as nothing is inside a rule plan leaves alone. Without a
                    # floor this is needed only where narrowed ports land on another rule's protocol and ports: a
                    # change request revoking and authorising one rule would keep the removal alone.
                    stays |= {(key, n) for n in {ipaddress.ip_network(r["cidr"], strict=False)
                                                 for r in revokes_per_proto_port.get(key, [])} & {*merged, *merged6}}
                    here = [n for k, n in stays if k == key]
                    merged = [n for n in merged if not any(n.subnet_of(k) for k in here if k.version == 4)]
                    merged6 = [n for n in merged6 if not any(n.subnet_of(k) for k in here if k.version == 6)]
                    if not merged and not merged6:
                        continue
                authorise_perms.append(_permission(proto, from_p, to_p, [
                    {"CidrIp": str(c), "Description": "sg-tightener evidence-based"}
                    for c in merged
                ], [{"CidrIpv6": str(c), "Description": "sg-tightener evidence-based"} for c in merged6]))

            counts.append(sum(len(p.get("IpRanges") or []) + len(p.get("Ipv6Ranges") or []) for p in authorise_perms)
                          + len(stays))
            if not ports_wanted or counts[0] <= budget or len(counts) == 3 or (len(counts) == 2 and counts[1] < counts[0]):
                break
        ports_kept = (f"narrowing ports too needs {counts[0]} rules, more than the group's budget of {budget}: "
                      "narrowed by source only") if len(counts) == 2 else None

        if stays:
            LOG.info("%s: %d rule(s) left as they are: each one's replacement is the rule itself",
                     sg["GroupId"], len(stays))  # with a floor, or where narrowed ports merge into another rule
            revokes_per_proto_port = {
                k: [r for r in rules if (k, ipaddress.ip_network(r["cidr"], strict=False)) not in stays]
                for k, rules in revokes_per_proto_port.items()}
            revokes_per_proto_port = {k: rules for k, rules in revokes_per_proto_port.items() if rules}
            # A rule that saw no traffic can still be exactly what another rule's ports narrow to: it is kept
            removed = [r for r in removed if ((r["protocol"], r["from_port"], r["to_port"]),
                                              ipaddress.ip_network(r["cidr"], strict=False)) not in stays]
        if removed:
            LOG.warning(
                "%s: %d eligible rule(s) saw no traffic and will be revoked with "
                "no replacement — check removed_without_evidence in the plan",
                sg["GroupId"], len(removed),
            )

        # If multiple eligible rules share a CIDR set but differ on ports,
        # the operator can ask to merge. We surface that here.
        port_merge_flagged = False
        port_ranges_by_proto: dict[str, list[tuple[int, int]]] = {}
        for k in revokes_per_proto_port:
            proto, fp, tp = k
            if fp is None or tp is None:
                continue
            port_ranges_by_proto.setdefault(str(proto), []).append((int(fp), int(tp)))
        for proto, ranges in port_ranges_by_proto.items():
            merged_ranges = merge_port_ranges(ranges)
            if len(merged_ranges) < len(ranges):
                port_merge_flagged = True

        revoke_perms = []
        restore_perms = []
        for (proto, from_p, to_p), rules in revokes_per_proto_port.items():
            v4, v6 = [r for r in rules if not r.get("v6")], [r for r in rules if r.get("v6")]
            revoke_perms.append(_permission(proto, from_p, to_p,
                                            [{"CidrIp": r["cidr"]} for r in v4],
                                            [{"CidrIpv6": r["cidr"]} for r in v6]))
            # What revert puts back: the same rules with their descriptions,
            # so a round trip leaves the group exactly as it was.
            restore_perms.append(_permission(proto, from_p, to_p, [
                {"CidrIp": r["cidr"], **({"Description": r["description"]} if r.get("description") else {})}
                for r in v4
            ], [{"CidrIpv6": r["cidr"], **({"Description": r["description"]} if r.get("description") else {})}
                for r in v6]))

        if not revoke_perms:  # nothing to narrow: every eligible rule is its own replacement
            continue
        if sg["GroupId"] in share_lost:
            LOG.warning("%s: AWS lost flow-log records (SKIPDATA) of one of its interfaces in %.3g%% of the window: a rule "
                        "used only then looks unused", sg["GroupId"], share_lost[sg["GroupId"]] * 100)
        plan_groups.append({
            "group_id": sg["GroupId"],
            "group_name": sg.get("GroupName"),
            "vpc_id": sg.get("VpcId"),
            "revoke": revoke_perms,
            "restore": restore_perms,
            "authorise": authorise_perms,
            "removed_without_evidence": removed,
            "port_merge_flagged": port_merge_flagged,
            **({"ports_kept": ports_kept} if ports_kept else {}),  # absent when ports were narrowed or nothing to narrow
            **({"records_lost": share_lost[sg["GroupId"]]} if sg["GroupId"] in share_lost else {}),
            "budget": budget,
            "current_rule_count": existing_total,
        })

    snapshot = [{
        "group_id": sg["GroupId"],
        "rules": sg.get("IpPermissions", []),
    } for sg in sgs]

    plan = {
        "schema": "sg-tightener.plan/v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "region": region,
        "max_rules": max_rules,
        "tolerance": tolerance,
        "prefix_threshold": prefix_threshold,
        "v6_prefix_threshold": v6_prefix_threshold,
        **({"min_prefix": min_prefix} if min_prefix < 32 else {}),  # absent without a floor: such plans read as before
        "groups": plan_groups,
        "skipped_groups": skipped,
        "snapshot_hash": state_hash(snapshot),
        **attribution,
    }
    return plan


def _list_network_interfaces(region: str) -> list[dict]:
    ec2 = _client("ec2", region)
    out: list[dict] = []
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        out.extend(page.get("NetworkInterfaces", []))
    return out


def _list_privatelink_services(region: str) -> tuple[list[dict] | None, list[dict] | None]:
    """(endpoint service configurations, their NLBs) owned in ``region``.

    Either is None when its API call fails; privatelink_provider_groups then
    errs on the side of not planning."""
    try:
        ec2 = _client("ec2", region)
        configs: list[dict] = []
        for page in ec2.get_paginator("describe_vpc_endpoint_service_configurations").paginate():
            configs.extend(page.get("ServiceConfigurations", []))
    except Exception as exc:  # noqa: BLE001 — any failure means "cannot clear NLB groups"
        LOG.warning("could not list PrivateLink endpoint services "
                    "(ec2:DescribeVpcEndpointServiceConfigurations failed: %s); groups on "
                    "load balancer interfaces will not be planned", exc)
        return None, None
    arns = sorted({a for c in configs for a in c.get("NetworkLoadBalancerArns", [])})
    if not arns:
        return configs, []
    try:
        elb = _client("elbv2", region)
        lbs: list[dict] = []
        for i in range(0, len(arns), 20):  # DescribeLoadBalancers takes at most 20 ARNs
            lbs.extend(elb.describe_load_balancers(LoadBalancerArns=arns[i:i + 20]).get("LoadBalancers", []))
    except Exception as exc:  # noqa: BLE001
        LOG.warning("could not describe the NLBs behind endpoint services "
                    "(elasticloadbalancing:DescribeLoadBalancers failed: %s); assuming they "
                    "enforce inbound rules on PrivateLink traffic", exc)
        return configs, None
    return configs, lbs


def _list_vpc_ipv6(region: str) -> list[str]:
    """The region's VPC IPv6 ranges; [] (only unique local IPv6 rules in scope) when they cannot be read."""
    try:
        ec2 = _client("ec2", region)
        out = []
        for page in ec2.get_paginator("describe_vpcs").paginate():
            for v in page.get("Vpcs", []):
                out += [a["Ipv6CidrBlock"] for a in v.get("Ipv6CidrBlockAssociationSet", [])
                        if a.get("Ipv6CidrBlock") and (a.get("Ipv6CidrBlockState") or {}).get("State", "associated")
                        == "associated"]  # fmt: skip
        return sorted(set(out))
    except Exception as exc:  # noqa: BLE001 — without them only unique local IPv6 rules are planned
        LOG.warning("could not read the VPCs' IPv6 ranges (ec2:DescribeVpcs failed: %s); only unique local "
                    "IPv6 rules will be planned", exc)
        return []


def plan_from_approved(approved: dict, region: str, *, coverage_check: bool = True, **kw) -> dict:
    """Build a plan from a loaded approved.json against ``region``'s groups.

    An approved/v2 file (with ``flows``) is planned per group, which also
    reads the region's network interfaces. A v1 file has no destinations and
    is planned per rule, with a warning.

    Five kinds of group are never planned (see ``skipped_groups``): groups the
    analysed flow logs do not cover, groups on NLBs behind PrivateLink
    endpoint services, whose consumers no flow log here can show, groups
    on no network interface, only on ones attached to nothing that saw no
    traffic, or on none that wrote a flow-log record (``interfaces_logged``),
    groups on an interface AWS lost records of in LOST_HELD of the window or
    more (``records_lost``), and groups reached only by replies and approved
    scanners (see build_plan).

    When approved.json does not record that coverage, planning would revoke
    rules on groups no flow log saw, so it is refused unless ``coverage_check``
    is False. The plan records which in ``coverage_checked``.
    """
    check = approved.get("flow_log_check") or {}
    resources = check.get("resources")
    missing = [f"{check[k]:.1f} hours of its flow logs {why}" for k, why in (
        ("cut_hours", "were cut at the row limit (sg_review keeps the busiest rows of an hour that holds more than a query returns)"),
        ("failed_hours", "failed to read (sg_review read tries them again when its --days reaches back to them)")) if check.get(k)]  # fmt: skip
    if missing:
        if coverage_check:
            raise SystemExit(f"approved.json is missing sources: {' and '.join(missing)}, so plan would revoke rules that "
                             "may be in use. Pass --no-coverage-check to plan with it anyway.")
        LOG.warning("--no-coverage-check: approved.json is missing sources: %s, so a rule in use may be planned as unused. "
                    "Review removed_without_evidence closely.", " and ".join(missing))
    if resources is None:
        if coverage_check:
            raise SystemExit(
                "approved.json does not record which VPCs, subnets or interfaces its flow "
                "logs cover (the flow logs could not be described, none delivering to the "
                "analysed destination was found, or the file predates 2.1.0 or was not "
                "written by analyse), so plan "
                "cannot hold back groups those logs never saw and would revoke their rules "
                "with no evidence. Re-run analyse where ec2:DescribeFlowLogs can see the "
                "flow logs, or pass --no-coverage-check to plan every group anyway.")
        LOG.warning(
            "--no-coverage-check: approved.json does not record which VPCs, subnets or "
            "interfaces its flow logs cover, so groups those logs never saw are planned "
            "too. Review removed_without_evidence closely.")
    sgs = _list_security_groups(region)
    interfaces = _list_network_interfaces(region)
    skip = groups_outside_flow_log_coverage(sgs, interfaces, resources)
    skip.update(privatelink_provider_groups(interfaces, *_list_privatelink_services(region)))
    kw.setdefault("own_v6", _list_vpc_ipv6(region))
    kw.setdefault("logged", approved.get("interfaces_logged"))
    kw.setdefault("lost", approved.get("records_lost"))

    flows = approved.get("flows")
    if flows is None:
        LOG.warning(
            "approved.json has no destination data (%s): every observed source "
            "inside a rule is granted to every group carrying that rule (per "
            "rule, not per group). Re-run analyse with this version for a "
            "per-group plan.", approved.get("schema", "no schema"),
        )
        plan = build_plan(sgs, approved["ips"], interfaces=interfaces, region=region, skip=skip, **kw)
        plan["unread_objects"] = warn_unread(approved, "approved.json")
        plan["coverage_checked"] = resources is not None and not missing
        return plan
    plan = build_plan(sgs, approved["ips"], flows=flows,
                      interfaces=interfaces, region=region, skip=skip, **kw)
    plan["unread_objects"] = warn_unread(approved, "approved.json")
    plan["coverage_checked"] = resources is not None and not missing
    if plan["unattributed_destinations"]:
        LOG.warning(
            "%d destination(s) in approved.json match no network interface in "
            "%s, were logged by one that is not there now (deleted, or "
            "another account's), or reached one with no security group that "
            "is not a gateway's; sources that "
            "reached only them are kept on every group whose "
            "rule admits them (per rule). See unattributed_destinations in the plan.",
            len(plan["unattributed_destinations"]), region,
        )
    if plan["logged_by_missing_interface"]:
        LOG.warning(
            "%d of those destination(s) are held by an interface in %s now, but their flows were logged by "
            "one that is not there (deleted, or another account's): the traffic may have gone to an earlier "
            "holder, so it is no evidence for the new holder's groups alone. See logged_by_missing_interface "
            "in the plan.",
            len(plan["logged_by_missing_interface"]), region,
        )
    if plan["sources_without_flows"]:
        LOG.warning(
            "%d address(es) in approved.json ips have no flow (added by hand or by "
            "sg_diagnose); they are kept on every group whose rule admits them.",
            len(plan["sources_without_flows"]),
        )
    return plan


# --------------------------------------------------------------------------- #
# Apply / revert
# --------------------------------------------------------------------------- #

def _current_snapshot_hash(region: str) -> str:
    sgs = _list_security_groups(region)
    snapshot = [{"group_id": sg["GroupId"], "rules": sg.get("IpPermissions", [])} for sg in sgs]
    return state_hash(snapshot)


def resolve_apply_region(plan: dict, cli_region: str | None, env: dict | None = None) -> str:
    """The region a plan is applied in.

    A plan records the region it was built from, and that is the only region
    whose snapshot hash it can match, so it wins. ``--region`` that disagrees
    is refused rather than silently ignored. Plans written before the region
    was recorded fall back to ``--region``, then AWS_REGION /
    AWS_DEFAULT_REGION.
    """
    env = os.environ if env is None else env
    planned = plan.get("region")
    if planned:
        if cli_region and cli_region != planned:
            raise SystemExit(
                f"plan was built in {planned} but --region is {cli_region}; "
                "a plan only applies in the region it was built from"
            )
        return planned
    region = cli_region or env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION")
    if not region:
        raise SystemExit(
            "this plan does not record its region (it predates that field); "
            "pass --region or re-run plan"
        )
    LOG.warning("plan does not record its region; applying in %s", region)
    return region


# --------------------------------------------------------------------------- #
# Integrity of plans and manifests
# --------------------------------------------------------------------------- #

SIGNING_KEY_ENV = "SG_TIGHTENER_SIGNING_KEY"


def _canonical(doc: dict) -> bytes:
    body = {k: v for k, v in doc.items() if k != "integrity"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def caller_arn() -> str:
    """Who is signing; empty when the caller cannot be read (it is a label, not a check)."""
    try:
        return boto3.client("sts").get_caller_identity()["Arn"]
    except Exception:  # noqa: BLE001
        return ""


def sign(doc: dict, by: str = "") -> dict:
    """Add an ``integrity`` block: SHA-256 of the canonical JSON, who, when, and
    an HMAC-SHA256 when ``SG_TIGHTENER_SIGNING_KEY`` is set. Returns ``doc``."""
    blob = _canonical(doc)
    block = {
        "sha256": hashlib.sha256(blob).hexdigest(),
        "by": by,
        "at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    key = os.environ.get(SIGNING_KEY_ENV, "")
    if key:
        block["hmac_sha256"] = hmac.new(key.encode("utf-8"), blob, hashlib.sha256).hexdigest()
    doc["integrity"] = block
    return doc


def verify(doc: dict) -> tuple[str, str]:
    """Return (status, message). Status is ok, unsigned, unverified (HMAC present
    or expected, but cannot be checked) or modified."""
    block = doc.get("integrity")
    if not isinstance(block, dict) or "sha256" not in block:
        return "unsigned", "no integrity block (written before 2.7.0, or by hand)"
    blob = _canonical(doc)
    if not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), str(block["sha256"])):
        return "modified", "contents changed since it was written (SHA-256 does not match)"
    key = os.environ.get(SIGNING_KEY_ENV, "")
    mac = block.get("hmac_sha256")
    if mac and key:
        good = hmac.new(key.encode("utf-8"), blob, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, str(mac)):
            return "modified", f"signature does not match {SIGNING_KEY_ENV} (re-signed or edited without the key)"
        return "ok", "signature verified"
    if mac:
        return "unverified", f"signed, but {SIGNING_KEY_ENV} is not set here; only the SHA-256 was checked"
    if key:
        return "unverified", f"{SIGNING_KEY_ENV} is set but the file was written without it; only the SHA-256 was checked"
    return "ok", "SHA-256 matches"


def check_integrity(doc: dict, what: str, path: str, *, allow_modified: bool = False) -> None:
    """Refuse a modified plan or manifest unless ``allow_modified``; warn on the rest."""
    status, msg = verify(doc)
    by = (doc.get("integrity") or {}).get("by") or "unknown"
    if status == "ok":
        LOG.info("%s %s: %s (written by %s)", what, path, msg, by)
    elif status == "modified":
        if not allow_modified:
            raise SystemExit(
                f"{what} {path}: {msg}.\n"
                f"Refusing to use it. Re-create it, or pass --allow-modified if the change was yours and reviewed."
            )
        LOG.warning("%s %s: %s; continuing because of --allow-modified", what, path, msg)
    else:
        LOG.warning("%s %s: %s", what, path, msg)


def _write_json(path: str, payload: dict, by: str | None = None) -> None:
    """Write ``payload``; with ``by`` (a caller ARN, possibly empty) sign it first."""
    if by is not None:
        sign(payload, by)
    text = json.dumps(payload, indent=2)
    # written beside the file and moved over it: the file is whole whenever it is read, also after a kill part way.
    # shortcut: a link or a device is written in place as before (a move would put a plain file where it was), and
    # the new file takes the default permissions, not the old file's; upgrade if either is ever asked for
    tmp = f"{path}.tmp" if not os.path.lexists(path) or (os.path.isfile(path) and not os.path.islink(path)) else path
    try:
        fh = open(tmp, "w", encoding="utf-8")
    except OSError:
        tmp = path  # no file can be made beside it (a folder that takes no new files), so in place as before
        fh = open(path, "w", encoding="utf-8")
    try:
        with fh:
            fh.write(text)  # a write that fails (a full disk) leaves the file itself as it was
        if tmp != path:
            try:
                os.replace(tmp, path)
            except OSError:
                # shortcut: the file is open elsewhere (Windows), so in place as before: a kill part way can cut it
                # short; upgrade if that is ever seen
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
    finally:
        if tmp != path and os.path.exists(tmp):
            with contextlib.suppress(OSError):  # left behind at worst: the failure above is the one to report
                os.remove(tmp)


def apply_plan(plan: dict, region: str, *, manifest_path: str, tool: str = "sg_tightener apply") -> None:
    """Apply ``plan`` group by group, recording each call before it is made.

    The manifest is rewritten before every AWS call, so it lists every change
    that was or may have been made, even if the process is killed part way or
    fails right after a call (reading the group back, the database). The call
    that failed stays listed: an error does not prove it changed nothing (a
    retry of a call that did arrive is answered "already there"). ``revert``
    undoes what is listed and skips a change that turns out not to have happened.
    So if someone adds the very rule a failed authorise lists while apply runs,
    revert removes it: the state before apply is what it restores.
    """
    current = _current_snapshot_hash(region)
    if current != plan["snapshot_hash"]:
        raise RuntimeError(
            "plan is stale — security group state changed since it was generated. "
            "Re-run plan and review again."
        )

    import sg_db  # every change is recorded in the security group database

    ec2 = sg_db.track(_client("ec2", region), region, tool, reason=f"plan of {plan.get('generated_at', 'unknown date')}")
    by = caller_arn()
    manifest = {
        "schema": "sg-tightener.manifest/v1",
        "applied_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "region": region,
        "complete": False,
        "groups": [],
    }
    for grp in plan["groups"]:
        gid = grp["group_id"]
        manifest_grp: dict = {"group_id": gid, "revoked": [], "authorised": []}
        try:
            if grp["revoke"]:
                # Record the rules as they were, descriptions included.
                manifest_grp["revoked"] = grp.get("restore") or grp["revoke"]
                manifest["groups"].append(manifest_grp)
                _write_json(manifest_path, manifest, by)
                ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=_clean_permissions(grp["revoke"]))
            if grp["authorise"]:
                manifest_grp["authorised"] = grp["authorise"]
                if not grp["revoke"]:
                    manifest["groups"].append(manifest_grp)
                _write_json(manifest_path, manifest, by)
                ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=_clean_permissions(grp["authorise"]))
        except Exception as exc:  # AWS, or what follows a call (the database): the way back is said
            raise SystemExit(
                f"apply HALTED on {gid}: {type(exc).__name__}: {exc}\n"
                f"Partial manifest written to {manifest_path}\n"
                f"Revert: sg_tightener.py revert --manifest {manifest_path}"
            ) from exc

    manifest["complete"] = True
    _write_json(manifest_path, manifest, by)
    LOG.info("apply complete; manifest written to %s", manifest_path)


def _one_by_one(perms: list[dict]) -> Iterator[dict]:
    """Each source of each permission as a permission of its own."""
    lists = ("IpRanges", "Ipv6Ranges", "UserIdGroupPairs", "PrefixListIds")
    for p in perms:
        for key in lists:
            for x in p.get(key) or []:
                yield {**{k: v for k, v in p.items() if k not in lists}, key: [x]}


def _settle(call, gid: str, perms: list[dict], settled: str) -> None:
    """``call`` (an authorise or a revoke) for ``perms``. When AWS answers ``settled`` (a rule is already there,
    or already gone: the manifest lists a call that never took effect), the call may have done nothing at all,
    so each rule is then sent on its own and only those already as wanted are skipped."""
    try:
        call(GroupId=gid, IpPermissions=perms)
        return
    except botocore.exceptions.ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != settled:
            raise
    failed = None
    for one in _one_by_one(perms):
        try:
            call(GroupId=gid, IpPermissions=[one])
        except Exception as exc:  # noqa: BLE001 - the rules after it are still tried: one failure does not hold back the rest
            if isinstance(exc, botocore.exceptions.ClientError) and exc.response.get("Error", {}).get("Code") == settled:
                LOG.warning("revert: already as wanted (%s; its description is left as it is) on %s: %s", settled, gid,
                            json.dumps(one, sort_keys=True))  # fmt: skip
            else:
                LOG.warning("revert: this rule could not be settled on %s: %s: %s", gid, json.dumps(one, sort_keys=True), exc)
                failed = failed or exc
    if failed:
        raise failed


def revert_from_manifest(manifest_path: str, *, allow_modified: bool = False, tool: str = "sg_tightener revert") -> None:
    import sg_db

    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    check_integrity(manifest, "manifest", manifest_path, allow_modified=allow_modified)
    ec2 = sg_db.track(_client("ec2", manifest["region"]), manifest["region"], tool,
                      reason=f"revert of {os.path.basename(manifest_path)}", strict=False)
    failures = 0
    for grp in reversed(manifest["groups"]):  # whatever fails (AWS, the database), the groups after it are still restored
        gid = grp["group_id"]
        if grp.get("authorised"):
            try:
                _settle(ec2.revoke_security_group_ingress, gid, _clean_permissions(grp["authorised"]), "InvalidPermission.NotFound")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                LOG.warning("revert: could not revoke the tightened rules on %s: %s", gid, exc)
        if grp.get("revoked"):
            try:
                _settle(ec2.authorize_security_group_ingress, gid, _clean_permissions(grp["revoked"]), "InvalidPermission.Duplicate")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                LOG.warning("revert: could not re-authorise original rules on %s: %s", gid, exc)
        # A rule found already as wanted made no call, so nothing recorded it. Also after a failed step: the change
        # may have reached AWS with only its record lost, and the next sg_db apply would then take the restored rules
        # away. Only the manifest's own rules are put right: any other change waiting in the database stays waiting
        try:
            ec2.record(gid, restored=_clean_permissions(grp.get("revoked") or []),
                       taken=_clean_permissions(grp.get("authorised") or []))
        except Exception as exc:  # noqa: BLE001
            failures += 1
            LOG.warning("revert: could not record %s in the database (run revert again): %s", gid, exc)
    if failures:
        raise SystemExit(f"revert finished with {failures} failed call(s); see the warnings above")
    LOG.info("revert complete")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _count(text: str) -> int:
    if not text.isdecimal():  # no sign, no fraction
        raise argparse.ArgumentTypeError("must be a whole number, 0 or more")
    return int(text)


def _prefix_length(text: str) -> int:
    if not text.isdecimal() or not 1 <= int(text) <= 32:
        raise argparse.ArgumentTypeError("must be an IPv4 prefix length, 1 to 32")
    return int(text)


def _scanner_cidr(text: str) -> str:
    try:
        net = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an IPv4 address or CIDR, such as 10.20.30.0/24") from None
    if not any(net.subnet_of(b) for b in RFC1918_BLOCKS):  # only private sources are evidence; 0.0.0.0/0 would hold every group
        raise argparse.ArgumentTypeError(
            "must be inside a private range (" + ", ".join(map(str, RFC1918_BLOCKS)) + "): only private sources count")
    return str(net)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sg_tightener.py", description=__doc__.splitlines()[0])
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="mode", required=True)

    a = sub.add_parser("analyse", help="read flow logs and write approved IP list")
    a.add_argument("--region", required=True)
    a.add_argument("--days", type=int, default=DEFAULT_DAYS)
    a.add_argument("--log-group", help="CloudWatch Logs group containing VPC flow logs")
    a.add_argument("--s3-bucket", help="S3 bucket containing VPC flow logs")
    a.add_argument("--s3-prefix", help="S3 prefix under --s3-bucket")
    a.add_argument("--allow-unreadable", type=_count, default=0, metavar="N",
                   help="with --s3-bucket: go on when up to N objects cannot be read, and record their keys. A "
                        "rule used only by traffic in them can then be removed (default 0: stop)")
    a.add_argument("--out", default="approved.json")

    pl = sub.add_parser("plan", help="emit a plan.json")
    pl.add_argument("--region", required=True)
    pl.add_argument("--approved", required=True)
    pl.add_argument("--max-rules", type=int, default=DEFAULT_MAX_RULES)
    pl.add_argument("--tolerance", type=float, default=DEFAULT_TOLERANCE)
    pl.add_argument("--prefix-threshold", type=int, default=DEFAULT_PREFIX_THRESHOLD)
    pl.add_argument("--min-prefix", type=_prefix_length, default=DEFAULT_MIN_PREFIX, metavar="N",
                    help="narrowest IPv4 replacement to write: 24 grants a source's /24 rather than its /32, never "
                         "past the rule replaced (default 32: no floor)")
    pl.add_argument("--scanner", type=_scanner_cidr, action="append", default=[], metavar="CIDR",
                    help="an approved scanner's IPv4 range (repeat for more): a group reached only by scanners and "
                         "replies to its own connections is held back, not narrowed to them")
    pl.add_argument("--out", default="plan.json")
    pl.add_argument("--no-narrow-ports", dest="narrow_ports", action="store_false",
                    help="narrow sources only: each replacement keeps its rule's protocol and ports")
    pl.add_argument("--no-coverage-check", dest="coverage_check", action="store_false",
                    help="plan even when approved.json does not record its flow logs' coverage, or has hours cut at the row limit or that failed to read")

    ap = sub.add_parser("apply", help="execute a plan")
    ap.add_argument("--plan", required=True)
    ap.add_argument("--region", help="only for plans that predate the recorded region; must match it otherwise")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--allow-modified", action="store_true",
                    help="apply a plan whose contents changed since plan wrote it")

    rv = sub.add_parser("revert", help="restore pre-apply state from a manifest")
    rv.add_argument("--manifest", required=True)
    rv.add_argument("--yes", action="store_true")
    rv.add_argument("--allow-modified", action="store_true",
                    help="revert from a manifest whose contents changed since apply wrote it")

    for q in (a, pl, ap, rv):
        add_profile_arg(q)
    return p


def _confirm(action: str) -> None:
    answer = input(f"Type 'yes' to {action}: ").strip().lower()
    if answer != "yes":
        sys.exit("aborted")


@friendly_login_errors
def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    args = _build_parser().parse_args(argv)
    use_profile(args.profile)

    if args.mode == "analyse":
        if args.allow_unreadable and (args.log_group or not args.s3_bucket):  # a log group is read first
            LOG.error("--allow-unreadable is for --s3-bucket: a log group has no objects to go on without")
            return 2
        cfg = AnalyseConfig(
            region=args.region,
            days=args.days,
            log_group=args.log_group,
            s3_bucket=args.s3_bucket,
            s3_prefix=args.s3_prefix,
            out_path=args.out,
            allow_unreadable=args.allow_unreadable,
        )
        run_analyse(cfg)
        return 0

    if args.mode == "plan":
        with open(args.approved, "r", encoding="utf-8") as fh:
            approved = json.load(fh)
        plan = plan_from_approved(
            approved,
            args.region,
            max_rules=args.max_rules,
            tolerance=args.tolerance,
            prefix_threshold=args.prefix_threshold,
            coverage_check=args.coverage_check,
            min_prefix=args.min_prefix,
            scanners=args.scanner,
            narrow_ports=args.narrow_ports,
        )
        _write_json(args.out, plan, caller_arn())
        LOG.info(
            "wrote plan covering %d groups to %s",
            len(plan["groups"]), args.out,
        )
        return 0

    if args.mode == "apply":
        with open(args.plan, "r", encoding="utf-8") as fh:
            plan = json.load(fh)
        check_integrity(plan, "plan", args.plan, allow_modified=args.allow_modified)
        region = resolve_apply_region(plan, args.region)
        warn_unread(plan, "this plan")
        if not args.yes:
            _confirm(f"apply this plan in {region}")
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        manifest_path = f"manifest-{ts}.json"
        apply_plan(plan, region, manifest_path=manifest_path)
        return 0

    if args.mode == "revert":
        if not args.yes:
            _confirm("revert from manifest")
        revert_from_manifest(args.manifest, allow_modified=args.allow_modified)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
