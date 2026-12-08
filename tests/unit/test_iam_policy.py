"""The shipped read policies grant every EC2 and CloudWatch Logs call sg_review makes (no AWS, no network)."""

import ast
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
POLICIES = ["iam-policy-read.json", "iam-policy.json"]
CLIENTS = {"ec2": "ec2", "logs": "logs"}  # variable name in sg_review.py -> IAM service prefix


def _action(service: str, op: str) -> str:
    return service + ":" + "".join(part.capitalize() for part in op.split("_"))


def _calls_made_by_sg_review() -> set:
    """IAM actions for every ``ec2.<op>(...)``, ``logs.<op>(...)`` and ``_pages(ec2, "<op>", ...)`` in sg_review.py."""
    tree = ast.parse((ROOT / "sg_review.py").read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in CLIENTS:
            found.add(_action(CLIENTS[fn.value.id], fn.attr))
        elif isinstance(fn, ast.Name) and fn.id == "_pages" and len(node.args) >= 2:
            client, op = node.args[0], node.args[1]
            if isinstance(client, ast.Name) and client.id in CLIENTS and isinstance(op, ast.Constant):
                found.add(_action(CLIENTS[client.id], op.value))
    return found


def _granted(policy: str) -> set:
    doc = json.loads((ROOT / policy).read_text(encoding="utf-8"))
    granted = set()
    for stmt in doc["Statement"]:
        if stmt.get("Effect") == "Allow":
            acts = stmt["Action"]
            granted.update([acts] if isinstance(acts, str) else acts)
    return granted


def test_the_scan_finds_the_calls_it_is_meant_to_check():
    calls = _calls_made_by_sg_review()
    assert {"ec2:DescribeSecurityGroups", "ec2:GetManagedPrefixListEntries", "logs:StartQuery"} <= calls


@pytest.mark.parametrize("policy", POLICIES)
def test_the_read_policy_allows_every_ec2_and_logs_call_sg_review_makes(policy):
    missing = sorted(_calls_made_by_sg_review() - _granted(policy))
    assert not missing, f"{policy} lacks {missing}"


def test_the_documented_sg_review_read_permissions_include_every_call():
    row = next(ln for ln in (ROOT / "docs" / "permissions.md").read_text(encoding="utf-8").splitlines()
               if ln.startswith("| `sg_review read`"))
    missing = sorted(a for a in _calls_made_by_sg_review() if f"`{a}`" not in row)
    assert not missing, f"docs/permissions.md sg_review read row lacks {missing}"
