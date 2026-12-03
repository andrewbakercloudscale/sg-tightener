"""The console page's reading aids: explanations that fold, back to top, and what a PDF must still carry."""

from __future__ import annotations

import re

import sg_console

PAGE = sg_console.ASSET.read_text(encoding="utf-8")


def _css_block(start: str) -> str:
    """The text of the CSS block that opens with `start`, braces balanced."""
    at = PAGE.index(start)
    depth, i = 0, PAGE.index("{", at)
    while True:
        depth += {"{": 1, "}": -1}.get(PAGE[i], 0)
        if depth == 0:
            return PAGE[at:i + 1]
        i += 1


def test_a_hidden_explanation_is_hidden_on_screen_only():
    """Hide explanation must never reach paper: a PDF goes to someone who was not at the screen."""
    rule = '[data-intro-fold="1"] .intro > :not(.intro-toggle) { display: none; }'
    assert PAGE.count(rule) == 1
    assert PAGE[:PAGE.index(rule)].rstrip().endswith("@media screen {"), "the fold rule sits outside @media screen"


def test_each_tab_and_popup_remembers_its_own_explanations():
    """Folding Risk overview leaves a tab the reader has not seen yet with its explanation open."""
    assert 'localStorage.getItem("sg-intro-" + scope.id)' in PAGE
    assert 'localStorage.setItem("sg-intro-" + scope.id, scope.dataset.introFold)' in PAGE
    assert 'document.querySelectorAll("main > section[id], dialog[id]")' in PAGE


def test_back_to_top_is_a_button_that_print_hides():
    assert '<button type="button" class="btn" id="toTop" hidden aria-label="Back to top">' in PAGE
    assert '$("toTop").hidden = window.scrollY < window.innerHeight' in PAGE
    hidden = _css_block("@media print {\n    @page { margin: 12mm; }")
    assert re.search(r"header, .tools,[^{]*\bbutton\b[^{]*\{ display: none !important; \}", hidden), \
        "the print rules no longer hide buttons, so Back to top and Hide explanation would print"
