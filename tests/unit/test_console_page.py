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


def test_no_page_says_that_every_rule_is_supported_while_hours_are_missing():
    """With an hour missing nothing is proposed, and Remediate said "the flow logs support every rule as it is"."""
    said = [ln for ln in PAGE.splitlines() if "support every rule as it is" in ln]
    assert len(said) == 1 and "T.incomplete ?" in said[0] and PAGE.count("NOTHING(T)") == 2
    assert not [ln for ln in PAGE.splitlines() if "cut at the row limit" in ln and "failed to read" not in ln]
    some, none = _js(["NOTHING"], ["NOTHING({incomplete: 2})", "NOTHING({})"])
    assert "2 rules may be in use" in some and "support" not in some and none.endswith("support every rule as it is.")
    assert "r.days ?? P.have_days" in PAGE.split("function auditWhy", 1)[1][:200], "the days read in the rule's own region"


def test_the_page_says_what_a_proposal_left_out():
    """It gave the number of rules asked for, and only the request's reason said that some were left out."""
    some, none = _js(["LEFT"], ['LEFT({left_out: "2 new rule(s) left out: <why>"})', 'LEFT({left_out: ""})'])
    assert (some, none) == (" 2 new rule(s) left out: <why>.", "")
    for call, uses in (("/api/tighten", 2), ("/api/remediate", 1)):
        said = ["LEFT" in x[:1600] for x in PAGE.split(f'await api("{call}", {{')[1:]]
        assert said == [True] * uses, call
    refused = next(ln for ln in PAGE.splitlines() if "not proposed: ${e.message}" in ln)
    applied = PAGE.split('$("actApplyGo").addEventListener', 1)[1][:300]
    assert "by.delete(region)" in refused and "of by.keys()" in applied, "Apply to AWS now took in the region that was refused"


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
    hidden = _css_block("@media print {\n    /* every PDF")
    assert re.search(r"header, .tools,[^{]*\bbutton\b[^{]*\{ display: none !important; \}", hidden), \
        "the print rules no longer hide buttons, so Back to top and Hide explanation would print"


def _js(names: list[str], calls: list[str], before: str = "") -> list:
    """Run single-line `const name = ...;` helpers from the page in node and return each call's result."""
    import json
    import shutil
    import subprocess

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    lines = [re.search(rf"^  const {n} = .*;$", PAGE, re.M).group(0) for n in names]
    js = 'const LOC = "en-GB";\n' + before + "\n" + "\n".join(lines) + f"\nconsole.log(JSON.stringify([{', '.join(calls)}]));"
    r = subprocess.run([node, "-e", js], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr[-800:]
    return json.loads(r.stdout)


def test_the_overview_opens_with_what_is_waiting_on_the_reader():
    got = _js(["overviewLine"], [
        "overviewLine({accounts: 3, outside: 1, requests: 2, auditOk: true})",
        "overviewLine({accounts: 3, outside: 0, requests: 1, auditOk: true})",
        "overviewLine({accounts: 160, outside: 0, requests: 0, auditOk: true})",
        "overviewLine({accounts: 1, outside: 0, requests: 0, auditOk: false})",
        "overviewLine({accounts: 0, outside: 0, requests: 0, auditOk: true})",
        "overviewLine({accounts: 2, outside: 4, requests: 0, auditOk: false})",
    ])
    assert got == [
        "2 things need you: 2 change requests are waiting for approval, and 1 rule was changed in AWS outside this tool.",
        "One thing needs you: 1 change request is waiting for approval.",
        "Nothing is waiting on you. 160 accounts in the database, and the audit record is intact.",
        "One thing needs you: the audit record is broken.",
        "No account has been read yet. Sign in below and read your accounts.",
        "2 things need you: the audit record is broken, and 4 rules were changed in AWS outside this tool.",
    ]


def test_the_sign_in_card_folds_only_when_nobody_needs_it():
    """Folded on a first run, mid sign-in or while signed in, it would hide the one thing the reader came to do."""
    got = _js(["ssoShouldFold"], [
        "ssoShouldFold({accounts: 3, signedIn: false, pending: false})",
        "ssoShouldFold({accounts: 0, signedIn: false, pending: false})",
        "ssoShouldFold({accounts: 3, signedIn: true, pending: false})",
        "ssoShouldFold({accounts: 3, signedIn: false, pending: true})",
    ])
    assert got == [True, False, False, False]
    note = _js(["ssoFoldNote"], ["ssoFoldNote(true)", "ssoFoldNote(false)"])
    assert "igned in" not in note[0] and "acting as the identity named at the top" in note[0],         "started with --profile the header names who is acting: the folded card must not say nobody is"
    assert note[1].startswith("Not signed in to AWS.") and all(n.endswith("The figures below are from what was last read.") for n in note)
    assert '$("ssoFoldNote").textContent = folded && !signedIn ? ssoFoldNote(!!(S && S.account)) : "";' in PAGE,         "a card the reader folded while signed in must not say nobody is"
    assert "ssoFoldDraw(signedIn);" in PAGE[PAGE.index("  async function loadSso() {"):PAGE.index("  async function loadSso() {") + 400]


def test_start_here_is_read_before_the_chart_and_says_why():
    """The list of accounts to act on is the answer; the chart is the evidence, so the list comes first."""
    for card in ("mFocus", "mOwn"):
        assert PAGE.index(f'<div id="{card}List"></div>') < PAGE.index(f'<div id="{card}"></div>'), f"{card}: the chart is above its list again"
    assert "<th>Why it is critical</th>" in PAGE
    assert "${why(i.accounts).join(\", \") || '<span class=\"muted\">nothing critical</span>'}" in PAGE


def test_every_pdf_gets_its_heading_from_one_place():
    """Twelve exports once built their own heading, and they drifted: date or time, stamp first or last."""
    assert PAGE.count('class="eyebrow">Security Tightener ·') == 1, "a PDF heading is built by hand again: use pdfHead"
    assert PAGE.count("pdfHead(") >= 12
    got = _js(["pdfHead"], ['pdfHead("audit", "Rules", "last 30 days")', 'pdfHead("Risk overview", "", "")'],
              before='const esc = (s) => String(s), when = () => "2 Dec 2026, 10:00", zone = () => "GMT+2";')
    assert got[0] == ('<div class="pdf-head"><div class="eyebrow">Security Tightener · audit</div><h2 style="margin:2px 0 4px">Rules</h2>'
                      '<p class="muted small">last 30 days</p><p class="muted small">Exported 2 Dec 2026, 10:00 GMT+2</p></div>')
    assert got[1] == '<div class="pdf-head"><div class="eyebrow">Security Tightener · Risk overview</div><p class="muted small">Exported 2 Dec 2026, 10:00 GMT+2</p></div>'
    # the time printed is this computer's own, so the heading names the zone: a PDF is read somewhere else
    assert _js(["zone"], ["zone(new Date(Date.UTC(2026, 11, 4)))"], before='process.env.TZ = "Asia/Tokyo";') == ["GMT+9"]
    assert _js(["zone"], ["zone(new Date(Date.UTC(2026, 11, 4)))"], before='process.env.TZ = "UTC";') == ["UTC"]
    assert _js(["zone"], ["zone(new Date(Date.UTC(2026, 5, 4)))", "zone(new Date(Date.UTC(2026, 11, 4)))"], before='process.env.TZ = "Europe/London";') == ["BST", "GMT"]
    foot = _css_block("@page { margin: 12mm 12mm 15mm;")
    assert '@bottom-right { content: "Page " counter(page) " of " counter(pages);' in foot


def test_a_printed_explanation_keeps_every_word():
    """Paper gets the explanation as a compact note. It must not get less of it: only the Technical detail button goes."""
    rule = _css_block("@media print { .intro {")
    assert "font-size: 10.5px" in rule and "background: none" in rule
    hidden = re.findall(r"([^{}]*)\{[^{}]*display: none", rule[len("@media print {"):])
    assert [h.strip() for h in hidden] == [".intro details > summary"], f"print hides part of an explanation: {hidden}"


def test_a_handful_of_accounts_are_ranked_as_bars_not_scattered_as_bubbles():
    got = _js(["FEW"], ["fewBars(0)", "fewBars(1)", "fewBars(5)", "fewBars(6)", "fewBars(160)"])
    assert got == [False, True, True, False, False]
    assert '$(F.id).innerHTML = few ? `<div class="fewbars">' in PAGE
    assert "@media print { .fewbar { display: grid !important; } }" in PAGE, "bars are buttons, and print hides buttons"
    card = PAGE[PAGE.index("  function exportCard(card) {"):]
    assert card.index('c.querySelectorAll("button.fewbar")') < card.index('c.querySelectorAll("button").forEach'),         "exportCard drops every button, so the bars must become rows before it does"


def test_a_whole_tab_pdf_carries_every_row_and_keeps_the_readers_place():
    """The lists are drawn 50 rows at a time. A PDF of the audit trail with only the 50 on screen would be a false record."""
    import json
    import shutil
    import subprocess

    import pytest
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    fn = _css_block("  function page(key, n, again) {")
    js = ("const LOC = 'en-GB', PAGE = 50, pageAt = {}, pageN = {}, redraw = {}; let printAll = false;\n" + fn + """
      const out = [];
      page("k", 120, null); pageAt.k = 1;
      out.push(page("k", 120, null));           // on screen: the second fifty
      printAll = true; out.push(page("k", 120, null)); printAll = false;
      out.push(page("k", 120, null));           // and back where the reader was
      console.log(JSON.stringify(out.map((p) => [p.a, p.b, p.bar === ""])));""")
    r = subprocess.run([node, "-e", js], capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr[-800:]
    assert json.loads(r.stdout) == [[50, 100, False], [0, 120, True], [50, 100, False]]
    for tab in ("tab-requests", "tab-audit", "tab-outbound"):
        assert PAGE.count(f'data-tabpdf="{tab}"') == 1 and f'"{tab}": () =>' in PAGE
    click = PAGE[PAGE.index('const b = ev.target.closest("[data-tabpdf]");'):PAGE.index("  function printSection(")]
    assert "try { await TABPDF[id](); } finally { printAll = false; }" in click, "a failed redraw would leave every list unpaged"
    assert ", null, () => TABPDF[id]());" in click, "after the print the tab must go back to 50 rows a page"


def test_a_change_request_counts_its_changes_and_marks_a_rule_opened_to_every_address():
    def add(src, d="in"):
        return f'{{op: "add", rule: {{direction: "{d}", source: "{src}"}}}}'

    rem = '{op: "remove", rule: {direction: "in", source: "0.0.0.0/0"}}'
    got = _js(["whatItDoes"], [
        f'whatItDoes([{rem}, {add("10.1.0.0/24")}, {add("10.2.0.0/24")}])',
        f'whatItDoes([{rem}])',
        f'whatItDoes([{add("203.0.113.0/24")}])',
        f'whatItDoes([{add("0.0.0.0/0")}, {add("::/0")}, {add("0.0.0.0/0", "out")}])',
        f'whatItDoes([{rem}, {add("::/0")}])',
    ])
    assert got == [
        {"wide": 0, "text": "Removes 1 rule and adds 2 rules in their place."},
        {"wide": 0, "text": "Removes 1 rule and adds none, so nothing new is let in or out."},
        {"wide": 0, "text": "Adds 1 rule and removes none, so it only opens access."},
        {"wide": 2, "text": "Adds 3 rules and removes none, so it only opens access. 2 added rules let in the whole internet (0.0.0.0/0 or ::/0)."},
        {"wide": 1, "text": "Removes 1 rule and adds 1 rule in their place. 1 added rule lets in the whole internet (0.0.0.0/0 or ::/0)."},
    ]
    assert "whatItDoes(r.changes)" in PAGE


def test_why_it_is_critical_survives_a_kind_of_risk_with_no_figure():
    """The External, SaaS and Internal lenses have kinds whose figure is null: calling it threw and froze the whole card."""
    got = _js(["critFigure"], [
        'critFigure(["Needs attention", () => "1 / 2", null], {attention: {critical: 7}})',
        'critFigure(["Needs attention (from the internet)", null, null], {attention: {critical: 7}})',
        'critFigure(["Never-seen, internet", null, null], {})',
        'critFigure(["High-risk let in", (a) => a.high_active, null], {high_active: 3})',
    ])
    assert got == ["7 critical", "", "", "3"]
    assert "critFigure(d, hit[0])" in PAGE and "d[1](hit[0])" not in PAGE


def test_a_tab_pdf_prints_what_the_filter_row_would_have_hidden():
    click = PAGE[PAGE.index('const b = ev.target.closest("[data-tabpdf]");'):PAGE.index("  function printSection(")]
    assert "b.dataset.count ? $(b.dataset.count).textContent.trim()" in click, "the row count sits in the filter row, which does not print"
    assert click.index("await TABPDF[id]()") < click.index("head.innerHTML = pdfHead("), "the count is read before the redraw that changes it"
    assert 'for (const d of sec.querySelectorAll("details:not([open])")) d.open = true;' in click, "changes behind Show all would be missing from the PDF"
    assert 'data-tabpdf="tab-audit" data-kind="audit trail" data-count="aN" data-cap="the newest 2,000 entries' in PAGE
    assert "/api/audit?limit=2000&" in PAGE, "the cap printed on the audit PDF no longer matches the request"
    buttons = re.findall(r"<button[^>]*data-tabpdf=[^>]*>", PAGE)
    assert len(buttons) == 3
    for b in buttons:
        count = re.search(r'data-count="(\w+)"', b)
        assert count, f"this tab's PDF heading prints no row count: {b[:90]}"
        assert PAGE.count(f'id="{count.group(1)}"') == 1
    assert '$("rqN").textContent = `${rows.length.toLocaleString(LOC)} request${rows.length === 1 ? "" : "s"}`;' in PAGE
    rule = "#requestList .card > .tools:first-child { display: flex !important; }"
    assert rule in _css_block("@media print {\n    /* every PDF"), "a printed request loses its number, status, account and proposer"
    assert 'id="rTwo" data-setting' in PAGE and "input:not([data-setting])" in PAGE, "Two-person approval is a setting, not a filter"


def test_counts_print_in_one_locale_and_a_risk_level_has_one_pill():
    """A browser set to German printed 1.234 and one set to South African English 1 234, in the same PDF pack as the review page's 1,234."""
    assert "toLocaleString(undefined" not in PAGE, "money is a count too: pass LOC"
    bare = [m.start() for m in re.finditer(r"\.toLocaleString\(\)", PAGE)]
    assert all("new Date(" in PAGE[max(0, at - 60):at] for at in bare), "a count is printed in the browser's locale: use toLocaleString(LOC)"
    assert len(bare) == 3 and PAGE.count('const LOC = "en-GB";') == 1 and PAGE.count(".toLocaleString(LOC)") > 150
    assert PAGE.count("const ymd = ") == 1
    assert PAGE.count('["low", "medium", "high", "critical"]') == 1, "a level's pill is built by hand again: use lvlPill"
    got = _js(["lvlPill"], ["lvlPill(3)", "lvlPill(0)"], before='const LCOL = ["var(--sev-low)", "m", "h", "var(--sev-critical)"], LNAME = ["low", "medium", "high", "critical"];')
    assert got == ['<span class="pill" style="--p:var(--sev-critical)">critical</span>', '<span class="pill" style="--p:var(--sev-low)">low</span>']
    assert ":root { --sev-low: var(--good); --sev-medium: var(--warn); --sev-high: var(--high); --sev-critical: var(--bad); }" in PAGE


def test_the_first_eight_bubbles_are_numbered_the_same_on_the_chart_the_list_and_the_key():
    got = _js(["bubbleNumbers"], ['bubbleNumbers(["a", "b", "c"])', 'bubbleNumbers(["a","b","c","d","e","f","g","h","i","j"])', "bubbleNumbers([])"])
    assert got == [{"a": 1, "b": 2, "c": 3}, {k: n + 1 for n, k in enumerate("abcdefgh")}, {}]
    draw = PAGE[PAGE.index("  function drawFocus(A, F = FOCUS) {"):PAGE.index("  let focusTimer = null;")]
    assert "numOf = bubbleNumbers(lead.map((i) => i.key));" in draw and "const list = pick ? [pick] : lead.slice(0, 5);" in draw,         "the list and the numbers must come from the same order, or row 2 is not bubble 2"
    for where, text in (("the bubble", 'class="fnum">${numOf[i.key]}</text>'), ("the key", "<span><b>${numOf[i.key]}</b> ${esc(i.label)}</span>"),
                        ("the list", '<b class="fnum-b">${numOf[i.key]}</b>')):
        assert text in draw, f"the number is missing from {where}"


def test_the_owner_pack_counts_owners_and_gives_each_their_own_page():
    got = _js(["packSummary"], ["packSummary(4, 41, 2, 7)", "packSummary(1, 1, 1, 1)", "packSummary(3, 9, 0, 0)", "packSummary(2, 41, 1, 9, 12)", "packSummary(0, 3, 0, 3, 3)"])
    assert got[3:] == [
        "2 owners for 29 accounts, and 12 accounts with no owner known. 9 accounts have at least one critical problem, under 1 owner.",
        "No owner is known for any of the 3 accounts. 3 accounts have at least one critical problem.",
    ]
    assert _js(["packSummary"], ["packSummary(0, 1, 0, 0, 1)"]) == ["No owner is known for the one account. No account has a critical problem."]
    follows = _js(["packFollows"], ["packFollows(3, 0)", "packFollows(3, 2)", "packFollows(0, 5)"])
    assert follows[:2] == ["One page for each owner follows.", "One page for each owner follows, then one for the accounts with no owner known."]
    assert "for each owner" not in follows[2] and follows[2].startswith("No page is addressed to anyone")
    groups = _js(["noOwner", "NO_OWNER", "packGroups"], [
        'packGroups([{label: "Owner not looked up yet", accounts: ["a", "b"], x: 5, y: 900, lvl: 3}, {label: "Team B", accounts: ["c"], x: 1, y: 10, lvl: 1},'
        ' {label: "No owner tag", accounts: ["d"], x: 2, y: 30, lvl: 2}, {label: "Team A", accounts: ["e"], x: 1, y: 200, lvl: 3}]).owners',
        'packGroups([{label: "Team A", accounts: ["e"], x: 1, y: 200, lvl: 3}]).owners.length',
    ])
    assert [g["label"] for g in groups[0]] == ["Team A", "Team B", "No owner known"], "nobody is addressed as 'Owner not looked up yet'; the unowned accounts come last, as one group"
    assert groups[0][2] == {"label": "No owner known", "accounts": ["a", "b", "d"], "x": 7, "y": 930, "lvl": 3} and groups[1] == 1
    assert '${OWN.tag ? `owner tag <b>${esc(OWN.tag)}</b>` : "no owner tag known"} · ${esc(PACK_RANGE)}' in PAGE, "with no tag known the heading read 'owner tag owner'"
    assert _js(["noOwner"], ['noOwner("Owner not looked up yet")', 'noOwner("No owner tag")', 'noOwner("No cost-centre tag")', 'noOwner("Team A")', 'noOwner("No way")']) == [True, True, True, False, False]
    assert got[:3] == [
        "4 owners for 41 accounts. 7 accounts have at least one critical problem, under 2 owners.",
        "1 owner for 1 account. 1 account has at least one critical problem, under 1 owner.",
        "3 owners for 9 accounts. No account has a critical problem.",
    ]
    assert PAGE.count("#cardPrint .pack-page { break-before: page; }") == 1, "every owner would run on from the last"
    pack = PAGE[PAGE.index("  function ownerPack() {"):PAGE.index('  $("mOwnPack").addEventListener("click", ownerPack);')]
    assert pack.count("pdfHead(") == 2 and 'document.body.classList.remove("print-card")' in pack and 'box.innerHTML = "";' in pack
    for wired in ("{named, owners} = packGroups(items)", "PACK_A.filter(isCrit).length, unowned))}", "esc(packFollows(named.length, unowned))", 'o.label === NO_OWNER ? `${accs.length === 1 ? "has" : "have"} no owner known`'):
        assert wired in pack, f"the pack no longer uses {wired[:40]}"
    assert "CUR = OWN;" in pack, "the pack would count risk by whichever chart was drawn last"
    assert pack.index("M.owners_pending") < pack.index("focusItems(PACK_A)"), "a pack printed during the tag lookup files every account under one stand-in owner"
    assert "esc(PACK_RANGE)" in pack and '$("mRange")' not in pack, "the window printed must be the one the figures were drawn for"
