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


def _js(name: str, calls: list[str], before: str = "") -> list:
    """Run one single-line `const name = ...;` helper from the page in node and return each call's result."""
    import json
    import shutil
    import subprocess

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    line = re.search(rf"^  const {name} = .*;$", PAGE, re.M).group(0)
    js = f"{before}\n{line}\nconsole.log(JSON.stringify([{', '.join(calls)}]));"
    r = subprocess.run([node, "-e", js], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr[-800:]
    return json.loads(r.stdout)


def _run(js: str):
    """Run page code in node and return what it prints as JSON."""
    import json
    import shutil
    import subprocess

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    r = subprocess.run([node, "-e", js], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr[-800:]
    return json.loads(r.stdout)


def test_one_region_refused_does_not_hide_the_requests_made_for_the_others():
    """A refusal or a lost connection in one region replaced the numbers of the requests already made."""
    fn = re.search(r"^  async function fitPropose\(btn\) \{\n.*?^  \}$", PAGE, re.M | re.S).group(0)
    js = """const box = {}, $ = (s) => box[s] ??= {value: "why"}, state = {fit: {}}, DATA = {account: "1", console: {token: "t"}};
        let answers;
        const fitPlans = () => Object.fromEntries(Object.keys(answers).map((r) => [r, {groups: []}]));
        const fetch = async (_, o) => { const a = answers[JSON.parse(o.body).region]; if (!a) throw new Error("connection lost"); return {ok: a[0], json: async () => a[1]}; };
        """ + fn + """
        (async () => { const out = [];
          for (answers of [{a: [true, {id: 5, status: "pending", left_out: "1 new rule(s) left out"}], b: null, c: [false, {error: "nothing to change"}], d: [true, {id: 6, status: "pending"}]},
                           {a: [true, {id: null, status: "nothing to change"}], b: null}]) {
            const btn = {}; await fitPropose(btn); out.push([box["#fitDone"].textContent, btn.disabled]); }
          console.log(JSON.stringify(out)); })();"""
    assert _run(js) == [
        ["a: request #5 (pending), 1 new rule(s) left out; b: not proposed: connection lost; c: not proposed: nothing to change; "
         "d: request #6 (pending). A second person approves it on the console's Requests tab, then Apply.", True],
        ["a: nothing to change; b: not proposed: connection lost.", False],
    ]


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


def test_the_page_says_for_how_many_of_the_hours_read_outbound_was_read():
    assert "Outbound read for ${er.hours} of the ${er.of} hours read in this range." in PAGE
    assert "${er.full ? ` In ${er.full} of them the outbound query hit the row limit: destinations can be missing.` : \"\"}" in PAGE
    assert "er.slices ?" in PAGE and ": er.on ?" in PAGE, "told to run read --egress on an account already read with it"


def test_the_answer_sits_above_the_description_and_is_redrawn_with_the_time_window():
    assert PAGE.index('id="verdict"') < PAGE.index("Every inbound rule in one account set against")
    body = PAGE[PAGE.index("  function attention() {"):PAGE.index("  function privatelink() {")]
    assert "verdict(items, counts);" in body, "the answer is not redrawn when the time window changes"
    assert 'id="att${i}"' in body and 'data-att-go="${i}"' in PAGE


def test_the_section_bar_counts_what_a_reader_would_act_on():
    got = _js("secItems", [
        'secItems({attention: {critical: 2, high: 3, medium: 1, low: 9}, refused: 140, active: 86}, [{status: "tighten"}, {status: "ok"}, {status: "unused"}, {status: "open"}]).map((x) => [x[0], x[2]])',
        "secItems({refused: 0, active: 0}, []).map((x) => x[2])",
    ])
    assert got[0] == [["attentionWrap", 6], ["secRefused", 140], ["secOver", 3], ["secActive", 86], ["networksWrap", None], ["secPorts", None], ["secHow", None]]
    assert got[1] == [0, 0, 0, 0, None, None, None]
    for sid, _ in got[0]:
        assert PAGE.count(f'id="{sid}"') == 1, f"the bar links to #{sid}, which is not one section of the page"


def test_a_long_table_shows_fifty_rows_and_the_last_page_is_short():
    got = _js("pageSpan", ["pageSpan(140, 0)", "pageSpan(140, 2)", "pageSpan(140, 9)", "pageSpan(100, 1)", "pageSpan(140, -1)"], before="const PER = 50;")
    assert got == [[0, 50], [100, 140], [100, 140], [50, 100], [0, 50]]


def test_paging_hides_rows_on_screen_only():
    """A PDF or a printout carries every row, whatever page the reader was on."""
    rule = "@media screen { tr.off { display: none; } }"
    assert PAGE.count(rule) == 1 and PAGE.count("tr.off {") == 1
    assert "@media print { .stickybar, .pager, .tools, .no-print, #toTop { display: none !important; }" in PAGE
    assert 'paged("refused", true);\n    paged("active", true);\n    secbar();' in PAGE


def test_the_used_bar_never_hides_a_rule_that_is_barely_used():
    got = _js("usedShare", ["usedShare(65536, 1)", "usedShare(65536, 0)", "usedShare(256, 256)", "usedShare(4, 9)", "usedShare(0, 0)", "usedShare(1e9, 1000)", "usedShare(256, -3)"])
    assert got == [6, 0, 100, 100, 0, 33, 0]
    assert 'style="width:${usedShare(r.allowed, r.here + (r.unattributed || 0))}%"' in PAGE, \
        "the bar must count what used this rule: addresses seen elsewhere in the account did not"


def test_a_heading_sorts_its_table_and_no_choice_keeps_the_page_order():
    rows = '[{src: "10.0.0.9", flows: 5, last: 30}, {src: "10.0.0.10", flows: 50, last: 10}, {src: "203.0.113.7", flows: 7}]'
    got = _js("sortRows", [
        f'sortRows({rows}, null).map((r) => r.flows)',
        f'sortRows({rows}, {{key: "flows", dir: -1}}).map((r) => r.flows)',
        f'sortRows({rows}, {{key: "src", dir: 1}}).map((r) => r.src)',
        f'sortRows({rows}, {{key: "last", dir: 1}}).map((r) => r.flows)',
    ])
    assert got == [[5, 50, 7], [50, 7, 5], ["10.0.0.9", "10.0.0.10", "203.0.113.7"], [7, 50, 5]]
    assert "const ref = sortRows(refusedShown(), state.sort?.refused);" in PAGE
    assert "state.sort?.active);" in PAGE


def test_the_summary_pdf_is_the_answer_and_needs_attention_only():
    rule = "body.print-summary main > :not(section:first-of-type):not(#attentionWrap) { display: none !important; }"
    assert PAGE.count(rule) == 1
    assert PAGE[:PAGE.index(rule)].count("@media print {") == 1 and "</style>" not in PAGE[PAGE.index("@media print {"):PAGE.index(rule)], \
        "the summary rule must sit in the print block: on screen it would blank the page"
    click = PAGE[PAGE.index('if (e.target.closest("#btnSummary")) {'):]
    click = click[:click.index("window.print(); return;")]
    assert 'document.body.classList.remove("print-summary")' in click, "the page stays in summary form after the PDF is saved"
    assert "for (const d of opened) d.open = true;" in click, "items past the sixth sit in a closed <details> and would not print"
    assert 'id="btnSummary"' in PAGE and 'class="btn no-print" id="btnSummary"' in PAGE


def test_the_red_team_fixes_on_the_review_page():
    assert ".pager[hidden] { display: none; }" in PAGE, "display: flex beats the hidden attribute, so short tables grow a pager"
    show = PAGE[PAGE.index("  function showTab(t) {"):]
    assert "if (state.rep) secbar();" in show[:show.index("\n  }")], "the section bar stays empty after a redraw on another tab"
    click = PAGE[PAGE.index('if (e.target.closest("#btnSummary")) {'):]
    click = click[:click.index("window.print(); return;")]
    assert "showTab(tab);" in click, "the reader is left on Traffic after the PDF"
    assert '$("#verdictWin").textContent = `Time window: ' in click, "the summary says 'in this time window' and never names it"
    assert "body.print-summary .summary-only { display: block; }" in PAGE and ".summary-only { display: none; }" in PAGE


def test_a_reason_shared_by_rules_is_written_once_and_no_reason_is_lost():
    got = _js("noteRefs", ['noteRefs(["wide", "", "public", "wide", null, "alone", "public", "wide"])', 'noteRefs(["a", "b", ""])', "noteRefs([])"])
    assert got == [{"wide": "A", "public": "B"}, {}, {}]
    row = PAGE[PAGE.index("  function ruleRow(r, refs = {}) {"):PAGE.index("  function csv() {")]
    assert '`<div class="muted small" title="${esc(r.note)}">Reason ${refs[r.note]}</div>` : `<div class="muted small">${esc(r.note)}</div>`' in row,         "a rule whose reason is not in the list above must still print it in full"
    assert "rules.map((r) => ruleRow(r, refs))" in PAGE, "Array.map passes the row number as the second argument"
    assert "const refs = noteRefs(rules.map((r) => r.note));" in PAGE, "the letters must come from the rows shown, or a row can point at a reason that is not listed"
