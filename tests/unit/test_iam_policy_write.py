"""The shipped write policies grant every EC2 call sg_remediate makes itself, such as Block at the network ACL
(no AWS, no network)."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
POLICIES = ["iam-policy.json", "iam-policy-write.json"]


def _ec2_calls(module: str) -> set:
    """The IAM action of every ``ec2.<op>(...)`` and ``ec2.get_paginator("<op>")`` in the module. Calls it makes
    through sg_db and sg_assets are not followed."""
    return _ec2_calls_in((ROOT / module).read_text(encoding="utf-8"))


def _ec2_calls_in(source: str) -> set:
    ops = set()
    for n in ast.walk(ast.parse(source)):
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id == "ec2"):  # fmt: skip
            if n.func.attr == "get_paginator":
                assert n.args and isinstance(n.args[0], ast.Constant), f"cannot tell what this pages: {ast.unparse(n)}"
            ops.add(n.args[0].value if n.func.attr == "get_paginator" else n.func.attr)
    return {"ec2:" + "".join(part.capitalize() for part in op.split("_")) for op in ops}


def _allows(policy: str) -> list:
    doc = json.loads((ROOT / policy).read_text(encoding="utf-8"))
    return [s for s in doc["Statement"] if s["Effect"] == "Allow"]


def _actions(stmt: dict) -> list:
    return [stmt["Action"]] if isinstance(stmt["Action"], str) else stmt["Action"]


def test_the_scan_finds_the_block_calls():
    assert {"ec2:DescribeNetworkAcls", "ec2:CreateNetworkAclEntry"} <= _ec2_calls("sg_remediate.py")
    paged = 'ec2.describe_vpcs()\nfor page in ec2.get_paginator("describe_network_interfaces").paginate(): pass'
    assert _ec2_calls_in(paged) == {"ec2:DescribeVpcs", "ec2:DescribeNetworkInterfaces"}


@pytest.mark.parametrize("policy", POLICIES)
def test_the_write_policy_allows_every_ec2_call_sg_remediate_makes(policy):
    granted = {a for s in _allows(policy) for a in _actions(s)}
    missing = sorted(_ec2_calls("sg_remediate.py") - granted)
    assert not missing, f"{policy} lacks {missing}"


def test_the_scoped_write_policy_lets_block_write_only_to_network_acls_in_its_vpc():
    (stmt,) = [s for s in _allows("iam-policy-write.json") if "ec2:CreateNetworkAclEntry" in _actions(s)]
    assert stmt["Resource"] == "arn:aws:ec2:REGION:ACCOUNT_ID:network-acl/*"
    assert stmt["Condition"] == {"ArnEquals": {"ec2:Vpc": "arn:aws:ec2:REGION:ACCOUNT_ID:vpc/VPC_ID"}}


def test_describe_network_acls_is_granted_on_every_resource():
    # the call has no resource-level permissions: in a statement scoped to a resource it would grant nothing
    for policy in POLICIES:
        (stmt,) = [s for s in _allows(policy) if "ec2:DescribeNetworkAcls" in _actions(s)]
        assert stmt["Resource"] == "*" and "Condition" not in stmt, policy


def test_the_single_role_policy_lets_block_write_to_any_network_acl():
    (stmt,) = [s for s in _allows("iam-policy.json") if "ec2:CreateNetworkAclEntry" in _actions(s)]
    assert stmt["Resource"] == "*" and "Condition" not in stmt


def test_the_permissions_doc_names_what_block_needs():
    row = next(ln for ln in (ROOT / "docs" / "permissions.md").read_text(encoding="utf-8").splitlines()
               if ln.startswith("| `sg_console.py` |"))
    for action in ("ec2:DescribeNetworkAcls", "ec2:CreateNetworkAclEntry"):
        assert f"`{action}`" in row, f"docs/permissions.md sg_console.py row lacks {action}"
