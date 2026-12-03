"""The review page's reading aids, and what must not reach a printed copy."""

from __future__ import annotations

import re

import sg_review

PAGE = (sg_review.ASSETS / "sg_review.html").read_text(encoding="utf-8")


def _print_hidden() -> str:
    """The selector list the print rule hides."""
    return re.search(r"@media print \{ ([^{]*) \{ display: none !important; \}", PAGE).group(1)


def test_back_to_top_is_a_button_that_never_prints():
    assert '<button type="button" class="btn" id="toTop" hidden aria-label="Back to top">' in PAGE
    assert '$("#toTop").hidden = window.scrollY < window.innerHeight' in PAGE
    assert "#toTop" in [s.strip() for s in _print_hidden().split(",")]


def _js(name: str, calls: list[str]) -> list:
    """Run one single-line `const name = ...;` helper from the page in node and return each call's result."""
    import json
    import shutil
    import subprocess

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    line = re.search(rf"^  const {name} = .*;$", PAGE, re.M).group(0)
    js = f"{line}\nconsole.log(JSON.stringify([{', '.join(calls)}]));"
    r = subprocess.run([node, "-e", js], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr[-800:]
    return json.loads(r.stdout)


def test_the_page_opens_with_how_much_needs_attention():
    got = _js("verdictLine", [
        "verdictLine({critical: 9, high: 2, medium: 14}, 3)",
        "verdictLine({}, 0)",
        "verdictLine({medium: 1}, 1)",
        "verdictLine({critical: 1, high: 1}, 2)",
        "verdictLine({high: 1200, low: 7, info: 3}, 3)",
        "verdictLine({critical: 0, high: 0, medium: 0, low: 4}, 0)",
    ])
    assert got == [
        "25 findings need attention: 9 critical, 2 high, 14 medium. Start with these 3, the worst first.",
        "Nothing needs attention in this time window.",
        "1 finding needs attention: 1 medium. Start with this one.",
        "2 findings need attention: 1 critical, 1 high. Start with these two.",
        "1,200 findings need attention: 1,200 high. Start with these 3, the worst first.",
        "Nothing needs attention in this time window.",
    ]


def test_the_answer_sits_above_the_description_and_is_redrawn_with_the_time_window():
    assert PAGE.index('id="verdict"') < PAGE.index("Every inbound rule in one account set against")
    body = PAGE[PAGE.index("  function attention() {"):PAGE.index("  function privatelink() {")]
    assert "verdict(items, counts);" in body, "the answer is not redrawn when the time window changes"
    assert 'id="att${i}"' in body and 'data-att-go="${i}"' in PAGE
