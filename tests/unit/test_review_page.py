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
