"""
The web views — a triage queue and a per-alert receipt.

The look is deliberately an audit ledger, not a hacker console: light "paper"
cards for the verdict receipt, a monospace ledger for the figures, set inside
a calm, modern operator shell (sidebar nav, command palette, light/dark
themes). That paper receipt is the product's whole argument made visual —
every decision shows its itemised reasoning and a running total, so the tool
earns trust instead of asking for it. No web fonts, CDNs, or client frameworks
— everything here is inline stdlib-rendered HTML/CSS/JS, so it renders
identically on an air-gapped analyst workstation.
"""

import html
import json
import re
import datetime as dt
import urllib.parse

import config


# ---------------------------------------------------------------------------
# Icons — a small hand-authored inline SVG set (stroke-based, 24x24 view box).
# No icon font, no CDN: every icon a page needs is inlined as markup.
# ---------------------------------------------------------------------------
ICONS = {
    "inbox": '<path d="M3 13h4l2 3h6l2-3h4"/><path d="M5 5h14l2 8v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-6z"/>',
    "folder": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "bar-chart": '<rect x="4" y="10" width="4" height="10" rx="1" fill="currentColor" stroke="none"/>'
                 '<rect x="10" y="5" width="4" height="15" rx="1" fill="currentColor" stroke="none"/>'
                 '<rect x="16" y="13" width="4" height="7" rx="1" fill="currentColor" stroke="none"/>',
    "list": '<circle cx="4" cy="6" r="1" fill="currentColor" stroke="none"/>'
            '<circle cx="4" cy="12" r="1" fill="currentColor" stroke="none"/>'
            '<circle cx="4" cy="18" r="1" fill="currentColor" stroke="none"/>'
            '<path d="M9 6h11M9 12h11M9 18h11"/>',
    "users": '<circle cx="9" cy="8" r="3.2"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/>'
             '<circle cx="17.5" cy="9" r="2.6"/><path d="M15.5 14.2c2.9.4 5 2.9 5 5.8"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 20c0-4.4 3.6-8 8-8s8 3.6 8 8"/>',
    "logout": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="M16 17l5-5-5-5"/><path d="M21 12H9"/>',
    "search": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="M20 20l-4.3-4.3"/>',
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1'
           'M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
    "moon": '<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z"/>',
    "keyboard": '<rect x="2" y="6" width="20" height="12" rx="2"/>'
                '<path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M6 14h12"/>',
    "chevron-left": '<path d="M14 5l-7 7 7 7"/>',
    "chevron-right": '<path d="M10 5l7 7-7 7"/>',
    "menu": '<path d="M3 6h18M3 12h18M3 18h18"/>',
    "download": '<path d="M12 3v12"/><path d="M7 10l5 5 5-5"/><path d="M4 19h16"/>',
    "x": '<path d="M6 6l12 12M18 6L6 18"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3.2 2"/>',
    "rows": '<path d="M4 6h16M4 12h16M4 18h16"/>',
    "rows-compact": '<path d="M4 5h16M4 9.5h16M4 14h16M4 18.5h16"/>',
    "alert-triangle": '<path d="M12 4l9.5 16H2.5z"/><path d="M12 9.5v4M12 17h.01"/>',
    "sparkle": '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/>',
}


def _icon(name, size=16, cls=""):
    inner = ICONS.get(name, "")
    cls_attr = f"icon {cls}".strip()
    return (
        f'<svg class="{cls_attr}" width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" '
        'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" '
        f'aria-hidden="true" focusable="false">{inner}</svg>'
    )


CSS = """
:root {
  /* Dark theme (default) — cool slate with a warm paper receipt. */
  --bg:#12161c; --surface:#1a2029; --surface-2:#212832; --surface-3:#2b3340;
  --border:#313b48; --border-strong:#3e4a59;
  --text:#e9edf2; --muted:#98a3b1; --faint:#6b7684;
  --paper:#f6f4ec; --paper-ink:#23282d; --paper-line:#d8d2c2;
  --escalate:#e35b56; --review:#e0a53c; --junk:#85909c;
  --accent:#4fb3af; --accent-ink:#0d2422; --accent-strong:#3d8f8c;
  --danger-tint:rgba(227,91,86,.12); --review-tint:rgba(224,165,60,.12); --ok-tint:rgba(60,190,140,.12);
  --shadow-sm:0 1px 2px rgba(0,0,0,.35); --shadow-md:0 10px 30px rgba(0,0,0,.38);
  --receipt-shadow:0 1px 0 rgba(0,0,0,.25), 0 14px 40px rgba(0,0,0,.28);
  --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  --radius-sm:7px; --radius:10px; --radius-lg:14px;
  /* Interactive-control sizing: one "standard" tier for every button/input/
     select, clearing the WCAG 2.2 AA touch-target floor (24px) with room to
     spare, matching the compact-desktop convention (~36-40px) Material 3 and
     GitHub Primer converge on. A "compact" tier exists only for the two
     lowest-risk, highest-frequency controls (saved-view delete, ATT&CK tag
     chips) and still hits the 24px AA floor exactly. */
  --ctrl-font:13px; --btn-pad:10px 16px; --field-pad:9px 12px; --ctrl-radius:8px;
  --compact-font:13px; --compact-pad:4px 9px; --del-size:24px;
  --sidebar-w:236px; --sidebar-w-collapsed:64px;
  color-scheme: dark;
}
:root[data-theme="light"] {
  --bg:#f3f5f8; --surface:#ffffff; --surface-2:#eef1f5; --surface-3:#e2e7ee;
  --border:#d9dfe6; --border-strong:#c2cad4;
  --text:#1c2430; --muted:#5b6675; --faint:#8891a0;
  --escalate:#c7433e; --review:#a8721c; --junk:#67717c;
  --accent:#278784; --accent-ink:#eafaf8; --accent-strong:#1f6a68;
  --danger-tint:rgba(199,67,62,.09); --review-tint:rgba(168,114,28,.10); --ok-tint:rgba(31,124,90,.10);
  --shadow-sm:0 1px 2px rgba(20,30,45,.06); --shadow-md:0 12px 30px rgba(20,30,45,.10);
  --receipt-shadow:0 0 0 1px var(--border), 0 12px 28px rgba(20,30,45,.12);
  color-scheme: light;
}
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) {
    --bg:#f3f5f8; --surface:#ffffff; --surface-2:#eef1f5; --surface-3:#e2e7ee;
    --border:#d9dfe6; --border-strong:#c2cad4;
    --text:#1c2430; --muted:#5b6675; --faint:#8891a0;
    --escalate:#c7433e; --review:#a8721c; --junk:#67717c;
    --accent:#278784; --accent-ink:#eafaf8; --accent-strong:#1f6a68;
    --danger-tint:rgba(199,67,62,.09); --review-tint:rgba(168,114,28,.10); --ok-tint:rgba(31,124,90,.10);
    --shadow-sm:0 1px 2px rgba(20,30,45,.06); --shadow-md:0 12px 30px rgba(20,30,45,.10);
    --receipt-shadow:0 0 0 1px var(--border), 0 12px 28px rgba(20,30,45,.12);
    color-scheme: light;
  }
}
:root { --slate-900:var(--bg); --slate-850:var(--surface); --slate-800:var(--surface-2); --slate-700:var(--surface-3); --line:var(--border); }

* { box-sizing:border-box; }
html { color-scheme: dark light; }
body {
  margin:0; background:var(--bg); color:var(--text);
  font-family:var(--sans); line-height:1.5;
  -webkit-font-smoothing:antialiased;
}
a { color:inherit; text-decoration:none; }
.icon { flex:0 0 auto; }
body > p { margin:56px auto; max-width:440px; padding:18px 22px; font-size:14px;
  color:var(--muted); text-align:center; background:var(--surface); border:1px solid var(--border);
  border-radius:var(--radius); }

/* ---------------------------------------------------------------------- */
/* App shell: sidebar + topbar + content                                   */
/* ---------------------------------------------------------------------- */
.app-shell { display:flex; min-height:100vh; }
.sidebar { width:var(--sidebar-w); flex:0 0 var(--sidebar-w); background:var(--surface);
  border-right:1px solid var(--border); display:flex; flex-direction:column;
  position:sticky; top:0; height:100vh; overflow-y:auto; z-index:20; }
.sidebar-top { display:flex; align-items:center; justify-content:space-between;
  padding:16px 14px; }
.wordmark { font-family:var(--mono); font-size:19px; font-weight:600; letter-spacing:-0.4px; color:var(--text); }
.wordmark b { color:var(--accent); font-weight:600; }
.wordmark-mini { display:none; font-family:var(--mono); font-size:19px; font-weight:700; color:var(--accent); }
.tagline { font-size:13px; color:var(--muted); letter-spacing:0.2px; }
.icon-btn { background:none; border:1px solid transparent; cursor:pointer; color:var(--muted);
  width:30px; height:30px; display:inline-flex; align-items:center; justify-content:center;
  border-radius:var(--ctrl-radius); flex:0 0 auto; }
.icon-btn:hover { color:var(--text); background:var(--surface-2); }
.side-nav { display:flex; flex-direction:column; gap:1px; padding:4px 10px; flex:1 1 auto; }
.side-sep { margin:14px 0 4px; padding:0 10px; }
.side-sep .side-label { font-size:10.5px; text-transform:uppercase; letter-spacing:0.8px; color:var(--faint); font-weight:600; }
.side-link { display:flex; align-items:center; gap:10px; padding:8px 10px; border-radius:var(--ctrl-radius);
  color:var(--muted); font-size:13.5px; border:none; background:none; cursor:pointer; width:100%;
  text-align:left; font-family:var(--sans); }
.side-link:hover { background:var(--surface-2); color:var(--text); }
.side-link.active { background:var(--accent); color:var(--accent-ink); font-weight:600; }
.side-link.active .icon { color:var(--accent-ink); }
.side-label { flex:1 1 auto; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
.side-kbd { font-family:var(--mono); font-size:10px; color:var(--faint); border:1px solid var(--border);
  border-radius:4px; padding:1px 5px; flex:0 0 auto; }
.side-link.active .side-kbd { color:var(--accent-ink); border-color:transparent; opacity:.7; }
.side-badge { font-family:var(--mono); font-size:10.5px; font-weight:700; color:var(--escalate);
  background:var(--danger-tint); border-radius:999px; padding:1px 7px; flex:0 0 auto; }
.side-link.active .side-badge { background:rgba(0,0,0,.15); color:var(--accent-ink); }
.sidebar-bottom { padding:10px; border-top:1px solid var(--border); display:flex; flex-direction:column; gap:1px; }
.side-signout-form { display:contents; }
.account-link { font-family:var(--mono); }
.icon-comfortable, .icon-sun { display:inline-flex; }
.icon-compact, .icon-moon { display:none; }
:root[data-theme="light"] .icon-sun { display:none; } :root[data-theme="light"] .icon-moon { display:inline-flex; }
@media (prefers-color-scheme:light) {
  :root:not([data-theme="dark"]) .icon-sun { display:none; }
  :root:not([data-theme="dark"]) .icon-moon { display:inline-flex; }
}
:root[data-density="compact"] .icon-comfortable { display:none; }
:root[data-density="compact"] .icon-compact { display:inline-flex; }
.avatar { display:inline-flex; align-items:center; justify-content:center; border-radius:50%;
  font-family:var(--mono); font-weight:700; font-size:10px; border:1px solid; flex:0 0 auto; }

@media (min-width:901px) {
  :root[data-sidebar="collapsed"] .sidebar { width:var(--sidebar-w-collapsed); flex-basis:var(--sidebar-w-collapsed); }
  :root[data-sidebar="collapsed"] .side-label, :root[data-sidebar="collapsed"] .side-kbd,
  :root[data-sidebar="collapsed"] .side-badge, :root[data-sidebar="collapsed"] .wordmark .side-label,
  :root[data-sidebar="collapsed"] .tagline { display:none; }
  :root[data-sidebar="collapsed"] .wordmark-mini { display:inline; }
  :root[data-sidebar="collapsed"] .side-link { justify-content:center; }
  :root[data-sidebar="collapsed"] .sidebar-top { justify-content:center; flex-direction:column; gap:10px; }
  :root[data-sidebar="collapsed"] .sidebar-collapse svg { transform:rotate(180deg); }
}

.app-main { flex:1 1 auto; min-width:0; display:flex; flex-direction:column; }
/* The topbar's background/border span the full app-main width (a full-bleed
   bar reads as part of the shell), but its actual content is centered in the
   same max-width column as .content below it — otherwise the title/actions
   would hug the far edges while the table beneath sits in a centered column,
   which looks like two different pages stacked on top of each other. */
.topbar { position:sticky; top:0; z-index:6;
  padding:18px 30px; background:color-mix(in srgb, var(--bg) 88%, transparent); backdrop-filter:blur(6px);
  border-bottom:1px solid var(--border); min-height:32px; }
.topbar-inner { display:flex; align-items:center; gap:14px; max-width:1600px; margin:0 auto; }
.mobile-nav-toggle { display:none; }
.topbar-title { flex:1 1 auto; min-width:0; }
.topbar-title h1 { margin:0; font-size:18px; font-weight:600; letter-spacing:-0.1px; }
.topbar-subtitle { margin:2px 0 0; font-size:12.5px; color:var(--muted); }
.topbar-actions { display:flex; align-items:center; gap:10px; flex:0 0 auto; }
/* Fill most of the viewport instead of stopping at a narrow fixed column —
   1600px comfortably covers laptop/desktop widths without a table row ever
   needing to stretch edge-to-edge on a 1920px+ monitor; margin:auto centers
   the leftover on anything wider instead of leaving it stranded on one side. */
.content { padding:22px 30px 90px; max-width:1600px; margin:0 auto; }
.sidebar-backdrop { display:none; }

@media (max-width:900px) {
  .sidebar { position:fixed; left:0; top:0; width:min(80vw,280px); flex-basis:auto;
    transform:translateX(-100%); transition:transform .18s ease; box-shadow:var(--shadow-md); }
  .app-shell.nav-open .sidebar, #app-shell.nav-open .sidebar { transform:translateX(0); }
  .mobile-nav-toggle { display:inline-flex; }
  .sidebar-backdrop { display:none; position:fixed; inset:0; background:rgba(0,0,0,.4); z-index:19; }
  #app-shell.nav-open .sidebar-backdrop { display:block; }
  .topbar { padding:14px 18px; }
  .content { padding:18px 18px 70px; }
}

/* bare (unauthenticated) shell — login / first-time setup */
.bare-shell { max-width:1200px; margin:0 auto; padding:36px 24px 80px; }
.bare-top { display:flex; align-items:center; gap:14px; margin-bottom:8px; }
.bare-theme-toggle { margin-left:auto; }
.bare-content { max-width:360px; margin:60px auto 0; }

.hint { font-family:var(--mono); font-size:11px; color:var(--faint); }
kbd { font-family:var(--mono); font-size:10px; border:1px solid var(--border);
  border-radius:4px; padding:1px 5px; margin-left:6px; color:var(--muted); background:var(--bg); }

/* ---------------------------------------------------------------------- */
/* stat tiles (dashboard filter row) + KPI cards (metrics)                 */
/* ---------------------------------------------------------------------- */
.toolbar { display:flex; justify-content:space-between; align-items:flex-start;
  flex-wrap:wrap; gap:14px; margin-bottom:22px; }
.chips { display:flex; gap:10px; flex-wrap:wrap; }
.chip { display:flex; align-items:baseline; gap:8px; padding:10px 14px;
  background:var(--surface); border:1px solid var(--border); border-radius:var(--radius);
  font-size:13px; color:var(--muted); transition:border-color .12s ease, transform .12s ease, background-color .12s ease; }
.chip:hover { border-color:var(--border-strong); transform:translateY(-1px); }
.chip .n { font-family:var(--mono); font-size:18px; font-weight:600; color:var(--text); }
.chip.active { border-color:var(--accent); background:color-mix(in srgb, var(--accent) 10%, var(--surface)); }
.chip.escalate .n { color:var(--escalate); }
.chip.review .n { color:var(--review); }
.chip.junk .n { color:var(--junk); }
.chip.snoozed .n { color:var(--accent); }

.kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:26px; }
.kpi-card { display:flex; align-items:center; gap:12px; padding:16px 18px; background:var(--surface);
  border:1px solid var(--border); border-radius:var(--radius); box-shadow:var(--shadow-sm); }
.kpi-icon { width:38px; height:38px; border-radius:var(--radius-sm); display:flex; align-items:center;
  justify-content:center; flex:0 0 auto; background:var(--surface-2); color:var(--accent); }
.kpi-icon.v-escalate { background:var(--danger-tint); color:var(--escalate); }
.kpi-icon.v-review { background:var(--review-tint); color:var(--review); }
.kpi-body .n { display:block; font-family:var(--mono); font-size:22px; font-weight:700; color:var(--text); line-height:1.15; }
.kpi-body .l { font-size:12px; color:var(--muted); }

/* ---------------------------------------------------------------------- */
/* alerts / toasts                                                         */
/* ---------------------------------------------------------------------- */
.alert { display:flex; align-items:center; gap:10px; border-radius:var(--radius);
  padding:11px 14px; margin-bottom:16px; font-size:13px; animation:alert-in .15s ease; }
.alert span:not(.icon) { flex:1 1 auto; }
.alert-close { background:none; border:none; color:inherit; opacity:.7; cursor:pointer;
  display:inline-flex; padding:2px; border-radius:5px; }
.alert-close:hover { opacity:1; background:rgba(0,0,0,.12); }
.alert-error { background:var(--danger-tint); border:1px solid var(--escalate); color:var(--escalate); }
.alert-success { background:var(--ok-tint); border:1px solid #2f9d6f; color:#2f9d6f; }
.alert-out { animation:alert-out .25s ease forwards; }
@keyframes alert-in { from { opacity:0; transform:translateY(-4px); } to { opacity:1; transform:none; } }
@keyframes alert-out { to { opacity:0; transform:translateY(-4px); } }

/* search */
.search-row { display:flex; gap:14px; align-items:center; flex-wrap:wrap; }
.search { display:flex; gap:8px; align-items:center; }
.search input[type=search], .search select { font-family:var(--mono); font-size:13px;
  padding:9px 12px; border-radius:var(--ctrl-radius); border:1px solid var(--border);
  background:var(--surface); color:var(--text); }
.search input[type=search] { min-width:220px; }
.search input[type=search]::placeholder { color:var(--faint); }
.search input[type=search]:focus, .search select:focus { outline:2px solid var(--accent); outline-offset:-1px; }
.search .clear { font-family:var(--mono); font-size:var(--ctrl-font); color:var(--muted);
  white-space:nowrap; padding:8px 4px; border-radius:6px; }
.search .clear:hover { color:var(--accent); }
.back { font-family:var(--mono); font-size:13px; color:var(--muted); padding:6px 4px; border-radius:6px; }
.back:hover { color:var(--accent); }

/* saved views */
.saved-views { display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin:0 0 20px; }
.chip.saved-view { padding:6px 6px 6px 12px; gap:6px; align-items:center; }
.chip.saved-view a { font-size:13px; color:var(--text); }
.chip.saved-view a:hover { color:var(--accent); }
.del-form { display:inline; }
.del { background:none; border:none; cursor:pointer; color:var(--faint);
  width:var(--del-size); height:var(--del-size); display:inline-flex;
  align-items:center; justify-content:center; font-size:15px; border-radius:6px; }
.del:hover { color:var(--escalate); background:var(--surface-2); }
.save-view { display:flex; gap:10px; align-items:center; }
.save-view input[type=text] { font-family:var(--mono); font-size:var(--ctrl-font); padding:var(--field-pad);
  border-radius:var(--ctrl-radius); border:1px solid var(--border); background:var(--surface); color:var(--text);
  width:160px; }
.save-view input[type=text]::placeholder { color:var(--faint); }

/* ---------------------------------------------------------------------- */
/* table                                                                   */
/* ---------------------------------------------------------------------- */
.table-wrap { overflow-x:auto; border:1px solid var(--border); border-radius:var(--radius); background:var(--surface); }
table { width:100%; border-collapse:collapse; font-size:14px; }
/* Fixed layout on the alert-listing tables (dashboard + case detail): auto
   layout lets one long unbreakable value (a UUID rule_id, a Windows path)
   claim unbounded width and starve every column after it off-screen. Fixed
   layout gives each column a stable share regardless of content, wrapping
   inside it instead. */
.alerts-table { table-layout:fixed; }
.alerts-table th:nth-child(2) { width:12%; }
.alerts-table th:nth-child(3) { width:10%; }
.alerts-table th:nth-child(4) { width:24%; }
.alerts-table th:nth-child(5) { width:14%; }
.alerts-table th:nth-child(6) { width:12%; }
.alerts-table th:nth-child(7) { width:7%; }
.alerts-table th:nth-child(8) { width:13%; }
.alerts-table td { overflow:hidden; text-overflow:ellipsis; }
.alerts-table td.mono { overflow-wrap:break-word; text-overflow:clip; }
thead th { text-align:left; font-size:11px; text-transform:uppercase;
  letter-spacing:0.7px; color:var(--faint); font-weight:600;
  padding:12px 14px; background:var(--surface-2); border-bottom:1px solid var(--border);
  position:sticky; top:0; z-index:2; }
tbody tr { border-bottom:1px solid var(--surface-2); border-left:3px solid transparent;
  transition:background-color .12s ease; }
tbody tr:last-child { border-bottom:none; }
tbody tr:hover { background:var(--surface-2); }
tbody tr.v-escalate { border-left-color:var(--escalate); }
tbody tr.v-review   { border-left-color:var(--review); }
tbody tr.v-junk     { border-left-color:var(--junk); }
tbody tr.focused { background:var(--surface-2); outline:2px solid var(--accent); outline-offset:-2px; }
td { padding:14px 16px; vertical-align:top; }
:root[data-density="compact"] td, :root[data-density="compact"] th { padding-top:7px; padding-bottom:7px; }
:root[data-density="compact"] .rule-desc { display:none; }
th.check, td.check { width:40px; padding-right:0; text-align:center; }
input[type=checkbox] { width:18px; height:18px; accent-color:var(--accent); cursor:pointer; }
.check-target { display:flex; align-items:center; justify-content:center;
  width:100%; height:100%; min-height:24px; padding:8px 0; cursor:pointer; }
td.num.v-escalate { color:var(--escalate); }
td.num.v-review   { color:var(--review); }
td.num.v-junk      { color:var(--junk); }

/* bulk actions */
.bulk-actions { display:flex; align-items:center; gap:20px; flex-wrap:wrap;
  margin-top:14px; }
.bulk-actions .bulk-label { font-size:13px; color:var(--muted); }
.bulk-actions select, .bulk-actions input[type=text],
.case-assign-form select { font-family:var(--mono); font-size:var(--ctrl-font);
  padding:var(--field-pad); border-radius:var(--ctrl-radius); border:1px solid var(--border);
  background:var(--surface); color:var(--text); }
.bulk-actions input[type=text] { width:170px; }
.bulk-actions input[type=text]::placeholder { color:var(--faint); }
/* Visually groups controls that act as one unit (e.g. "reassign to X" =
   select + button) inside a crowded row, and separates unrelated groups
   (verdict buttons / reassign / snooze) with a divider instead of letting
   them all read as one undifferentiated cluster. */
.action-group { display:inline-flex; align-items:center; gap:10px; }
.action-group + .action-group { margin-left:10px; padding-left:20px; border-left:1px solid var(--border); }
/* The "small inline" input/select style used in tight admin-table rows
   (role select, password reset, scope add) — same standard tier as every
   other field, just on a darker background to read as "inline with a table
   row" rather than a standalone form field. */
.inline-input { font-family:var(--mono); font-size:var(--ctrl-font); padding:var(--field-pad);
  background:var(--bg); border:1px solid var(--border); border-radius:var(--ctrl-radius);
  color:var(--text); }
td.mono, .mono { font-family:var(--mono); }
td.rule-cell { overflow-wrap:break-word; }
.rule-desc { color:var(--muted); font-size:12.5px; margin-top:2px; overflow-wrap:break-word; }
.num { text-align:right; font-family:var(--mono); font-weight:600; font-variant-numeric:tabular-nums; }
.time { color:var(--muted); white-space:nowrap; }

/* verdict pill */
.pill { display:inline-block; font-family:var(--mono); font-size:11px;
  font-weight:600; letter-spacing:0.6px; text-transform:uppercase;
  padding:3px 9px; border-radius:999px; border:1px solid; white-space:nowrap; }
.pill.v-escalate { color:var(--escalate); border-color:var(--escalate); background:var(--danger-tint); }
.pill.v-review   { color:var(--review);   border-color:var(--review);   background:var(--review-tint); }
.pill.v-junk     { color:var(--junk);     border-color:var(--junk);     background:rgba(127,139,152,.08); }
.pill.muted      { color:var(--faint);    border-color:var(--border);   background:none; }

/* assignment owner tag */
.owner { display:inline-flex; align-items:center; gap:5px; margin-top:4px; }
.owner-tag { display:inline-block; font-family:var(--mono); font-size:10.5px;
  color:var(--accent); white-space:nowrap; }

.empty { padding:56px 24px; text-align:center; color:var(--muted); }
.empty .icon { color:var(--faint); margin-bottom:10px; }
.empty code { font-family:var(--mono); color:var(--accent);
  background:var(--surface-2); padding:2px 7px; border-radius:5px; }

/* detail layout */
.detail { display:grid; grid-template-columns:1fr 1.1fr; gap:26px; align-items:start; }
@media (max-width:760px) { .detail { grid-template-columns:1fr; } }
.panel-label { font-size:11px; text-transform:uppercase; letter-spacing:0.8px;
  color:var(--faint); font-weight:600; margin:0 0 12px; }

/* facts */
.facts { background:var(--surface); border:1px solid var(--border);
  border-radius:var(--radius); padding:18px 20px; }
.facts dl { margin:0; display:grid; grid-template-columns:auto 1fr; gap:9px 16px; }
.facts dt { color:var(--faint); font-size:12px; padding-top:2px; }
.facts dd { margin:0; font-family:var(--mono); font-size:13.5px; word-break:break-word; }

/* the receipt — the signature element */
.receipt { background:var(--paper); color:var(--paper-ink); border-radius:var(--radius-lg);
  padding:26px 26px 30px; font-family:var(--mono);
  box-shadow:var(--receipt-shadow); }
.receipt-head { text-align:center; border-bottom:2px dashed var(--paper-line);
  padding-bottom:14px; margin-bottom:16px; }
.receipt-head .h { font-weight:600; font-size:15px; letter-spacing:0.3px; }
.receipt-head .sub { color:#7c8088; font-size:11.5px; margin-top:3px; }
.li { display:flex; flex-wrap:wrap; align-items:baseline; gap:8px; padding:7px 0; }
.li .label { flex:0 0 auto; font-weight:600; }
.li .leader { flex:1 1 auto; border-bottom:1px dotted var(--paper-line); transform:translateY(-3px); }
.li .pts { flex:0 0 auto; font-weight:600; font-variant-numeric:tabular-nums; }
.li .pts.pos { color:#c0433f; }
.li .pts.neg { color:#2f7d52; }
.li .detail { flex-basis:100%; color:#6b6f77; font-size:11.5px; padding-left:2px; margin-top:-2px; }
.total { display:flex; justify-content:space-between; align-items:baseline;
  border-top:2px solid var(--paper-ink); margin-top:14px; padding-top:12px;
  font-weight:700; font-size:16px; }
.total .pts { font-variant-numeric:tabular-nums; }
.stamp-row { text-align:center; margin-top:22px; }
.stamp { display:inline-block; font-weight:700; letter-spacing:2px;
  text-transform:uppercase; font-size:18px; padding:8px 18px;
  border:3px double currentColor; border-radius:6px; transform:rotate(-4.5deg);
  opacity:.92; }
.stamp.v-escalate { color:#c0433f; }
.stamp.v-review   { color:#b9821f; }
.stamp.v-junk     { color:#767f89; }
.stamp .why { display:block; font-size:9.5px; letter-spacing:1px; font-weight:600;
  margin-top:4px; color:#6b6f77; }

/* MITRE ATT&CK tags on the receipt */
.attack-tags { display:flex; flex-wrap:wrap; gap:8px; justify-content:center;
  border-bottom:2px dashed var(--paper-line); padding-bottom:12px; margin-bottom:12px; }
.attack-tag { font-size:var(--compact-font); font-weight:600; color:#4a4e57;
  border:1px solid var(--paper-line); border-radius:6px; padding:var(--compact-pad);
  background:rgba(0,0,0,.03); white-space:nowrap; }
.attack-tag:hover { border-color:#4a4e57; }
.attack-tag .tname { font-weight:400; color:#6b6f77; }

/* feedback */
.feedback { margin-top:24px; }
.feedback form { display:flex; gap:12px; flex-wrap:wrap; }
.btn { font-family:var(--mono); font-size:var(--ctrl-font); font-weight:600; cursor:pointer;
  padding:var(--btn-pad); border-radius:var(--ctrl-radius); border:1px solid var(--border);
  background:var(--surface); color:var(--text); display:inline-flex; align-items:center; gap:7px;
  transition:border-color .12s ease, background-color .12s ease, transform .05s ease; }
.btn:hover { border-color:var(--border-strong); background:var(--surface-2); }
.btn:active { transform:translateY(1px); }
.btn.tp { border-color:var(--escalate); color:var(--escalate); }
.btn.fp { border-color:#2f9d6f; color:#2f9d6f; }
/* Hierarchy — reuses the app's existing verdict-severity color language
   rather than a generic Bootstrap-style scheme: primary = the one commit
   action on a standalone form; danger/warn mirror escalate/review exactly
   as .tp/.fp already do for verdicts. */
.btn.primary { background:var(--accent); border-color:var(--accent); color:var(--accent-ink); font-weight:700; }
.btn.primary:hover { background:var(--accent-strong); border-color:var(--accent-strong); }
.btn.danger { border-color:var(--escalate); color:var(--escalate); }
.btn.danger:hover { background:var(--danger-tint); }
.btn.warn { border-color:var(--review); color:var(--review); }
.btn.warn:hover { background:var(--review-tint); }
.decided { font-family:var(--mono); font-size:13px; color:var(--muted);
  background:var(--surface); border:1px solid var(--border);
  border-radius:var(--radius-sm); padding:12px 16px; }
.decided b.tp { color:var(--escalate); } .decided b.fp { color:#2f9d6f; }

/* snooze */
.snooze { margin-top:24px; }
.snooze form { display:flex; gap:14px; flex-wrap:wrap; align-items:center; }
.snooze .decided { margin-bottom:12px; }
.snooze input[type=text] { font-family:var(--mono); font-size:var(--ctrl-font); padding:var(--field-pad);
  border-radius:var(--ctrl-radius); border:1px solid var(--border); background:var(--surface); color:var(--text); }
.snooze input[type=text]::placeholder { color:var(--faint); }
/* Groups of forms/buttons that belong together but are built as separate
   inline elements (e.g. Claim all / Assign / Close on the case header) —
   one shared gap instead of ad-hoc per-element margins. */
.form-row { display:inline-flex; flex-wrap:wrap; align-items:center; gap:12px; }

/* audit timeline */
.timeline { margin-top:24px; }
.timeline ol { list-style:none; margin:0; padding:0; border-left:2px solid var(--border); }
.timeline li { position:relative; padding:4px 0 4px 18px; font-size:12.5px; color:var(--muted); }
.timeline li::before { content:""; position:absolute; left:-5px; top:11px;
  width:8px; height:8px; border-radius:50%; background:var(--surface-3);
  border:1px solid var(--border); }
.timeline li.hot::before { background:var(--accent); border-color:var(--accent); }
.timeline .t { font-family:var(--mono); font-size:11px; color:var(--faint); margin-right:8px; }
.timeline .who { font-family:var(--mono); color:var(--text); }

details.raw { margin-top:26px; }
details.raw summary { cursor:pointer; color:var(--muted); font-family:var(--mono);
  font-size:13px; }
details.raw pre { background:var(--surface); border:1px solid var(--border);
  border-radius:8px; padding:16px; overflow:auto; font-size:12.5px;
  color:var(--muted); max-height:420px; }

/* metrics */
.chart-card { background:var(--surface); border:1px solid var(--border);
  border-radius:var(--radius); padding:18px 20px; margin-bottom:26px; }
.chart-card svg { display:block; width:100%; height:auto; }
.legend { display:flex; gap:16px; flex-wrap:wrap; margin-top:10px;
  font-family:var(--mono); font-size:11px; color:var(--muted); }
.legend .swatch { display:inline-block; width:10px; height:10px;
  border-radius:2px; margin-right:5px; vertical-align:-1px; }

/* ---------------------------------------------------------------------- */
/* modal + command palette                                                 */
/* ---------------------------------------------------------------------- */
.modal-backdrop { position:fixed; inset:0; background:rgba(8,10,14,.55); z-index:50; }
.modal { position:fixed; top:14%; left:50%; transform:translateX(-50%); width:min(520px,90vw);
  background:var(--surface); border:1px solid var(--border-strong); border-radius:var(--radius-lg);
  box-shadow:var(--shadow-md); z-index:51; max-height:70vh; overflow:auto; }
.modal-head { display:flex; align-items:center; justify-content:space-between; padding:16px 20px;
  border-bottom:1px solid var(--border); }
.modal-head h2 { margin:0; font-size:15px; }
.modal-body { padding:14px 20px 20px; }
.shortcut-group h3 { font-size:11px; text-transform:uppercase; letter-spacing:0.6px; color:var(--faint);
  margin:16px 0 8px; }
.shortcut-group:first-child h3 { margin-top:0; }
.shortcut-row { display:flex; align-items:center; gap:10px; padding:5px 0; font-size:13px; color:var(--text); }
.shortcut-row kbd { margin-left:0; min-width:20px; text-align:center; }

.cmdk { position:fixed; top:12%; left:50%; transform:translateX(-50%); width:min(600px,92vw);
  background:var(--surface); border:1px solid var(--border-strong); border-radius:var(--radius-lg);
  box-shadow:var(--shadow-md); z-index:51; overflow:hidden; }
.cmdk-input-row { display:flex; align-items:center; gap:10px; padding:14px 16px; border-bottom:1px solid var(--border); }
.cmdk-input-row .icon { color:var(--faint); }
.cmdk-input-row input { flex:1 1 auto; border:none; background:none; outline:none; color:var(--text);
  font-family:var(--sans); font-size:15px; }
.cmdk-input-row input::placeholder { color:var(--faint); }
.cmdk-results { max-height:min(50vh,420px); overflow:auto; padding:8px; }
.cmdk-group { font-size:10.5px; text-transform:uppercase; letter-spacing:0.6px; color:var(--faint);
  padding:10px 10px 4px; }
.cmdk-item { display:flex; align-items:center; gap:10px; padding:10px 12px; border-radius:var(--ctrl-radius);
  color:var(--text); font-size:13.5px; }
.cmdk-item.sel, .cmdk-item:hover { background:var(--surface-2); }
.cmdk-label { flex:1 1 auto; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.cmdk-tag { font-family:var(--mono); font-size:11px; color:var(--faint); }
.cmdk-pill { font-family:var(--mono); font-size:9.5px; font-weight:700; padding:2px 6px; border-radius:5px;
  border:1px solid; text-transform:uppercase; flex:0 0 auto; }
.cmdk-pill.v-escalate { color:var(--escalate); border-color:var(--escalate); }
.cmdk-pill.v-review { color:var(--review); border-color:var(--review); }
.cmdk-pill.v-junk { color:var(--junk); border-color:var(--junk); }
.cmdk-empty { padding:22px; text-align:center; color:var(--faint); font-size:13px; }

a:focus-visible, .btn:focus-visible, summary:focus-visible, .chip:focus-visible, .side-link:focus-visible,
.icon-btn:focus-visible, .cmdk-item:focus-visible,
input:focus-visible, select:focus-visible, textarea:focus-visible {
  outline:2px solid var(--accent); outline-offset:2px; }
select, input[type=checkbox] { cursor:pointer; }
@media (prefers-reduced-motion:reduce) { * { transition:none !important; animation:none !important; } }
@media (max-width:560px) { .content { padding:16px 14px 60px; } .rule-desc { max-width:200px; } }

/* small screens: alert/case tables become a stack of cards instead of a
   horizontally-scrolling table */
@media (max-width:680px) {
  .table-wrap table, .table-wrap tbody, .table-wrap tr, .table-wrap td { display:block; }
  .table-wrap thead { display:none; }
  .table-wrap tbody tr { border:1px solid var(--border); border-radius:var(--radius); margin:10px; padding:2px 0; }
  .table-wrap tbody tr.v-escalate { border-left:3px solid var(--escalate); }
  .table-wrap tbody tr.v-review   { border-left:3px solid var(--review); }
  .table-wrap tbody tr.v-junk     { border-left:3px solid var(--junk); }
  .table-wrap td { display:flex; justify-content:space-between; align-items:flex-start;
    gap:12px; border-bottom:1px solid var(--surface-2); }
  .table-wrap td:last-child { border-bottom:none; }
  .table-wrap td::before { content:attr(data-label); flex:0 0 auto; color:var(--faint);
    font-size:11px; text-transform:uppercase; letter-spacing:0.5px; padding-top:2px; }
  .table-wrap td.check { justify-content:flex-end; }
  .table-wrap td.check::before { content:none; }
  /* .check-target fills the whole cell for a big desktop hit-zone (table
     cells don't stretch a child automatically); in the mobile card layout
     td.check is already a flex row justified to the end, so let the label
     size to its content instead of stretching full-width and re-centering
     the checkbox away from that edge. */
  .table-wrap td.check .check-target { width:auto; height:auto; padding:8px 12px; }
  .table-wrap td.rule-cell { flex-direction:column; align-items:flex-start; gap:4px; }
  .table-wrap td.rule-cell .rule-desc { max-width:100%; }
}
"""

VERDICT_CLASS = {"ESCALATE": "v-escalate", "REVIEW": "v-review", "JUNK": "v-junk"}
VERDICT_WHY = {
    "ESCALATE": "look now",
    "REVIEW": "needs a human",
    "JUNK": "auto-closed",
}


def _esc(value):
    return html.escape("" if value is None else str(value))


def _fmt_time(iso):
    try:
        return dt.datetime.fromisoformat(iso).strftime("%b %d, %H:%M")
    except Exception:
        return iso or "—"


def _qs(**params):
    """Build a /?key=value query string from truthy params only."""
    pairs = [(k, str(v)) for k, v in params.items() if v]
    return "/?" + urllib.parse.urlencode(pairs) if pairs else "/"


def _filter_qs(verdict, q, snoozed, age, assigned=None):
    """The current queue filter as a bare query string, for alert detail links."""
    pairs = []
    if verdict:
        pairs.append(("verdict", verdict))
    if q:
        pairs.append(("q", q))
    if snoozed:
        pairs.append(("snoozed", "1"))
    if age:
        pairs.append(("age", str(age)))
    if assigned:
        pairs.append(("assigned", assigned))
    return urllib.parse.urlencode(pairs)


# ---------------------------------------------------------------------------
# Avatars — deterministic initials + color hash, no image upload/CDN needed.
# ---------------------------------------------------------------------------
_AVATAR_PALETTE = ("#e35b56", "#e0a53c", "#4fb3af", "#7c8cf8", "#c7699a", "#5fb87a", "#e08a4f", "#6ea8d8")


def _initials(username):
    parts = [p for p in re.split(r"[._\-\s]+", username) if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[1][0]).upper()
    return username[:2].upper()


def _avatar_html(username, size=22):
    if not username:
        return ""
    color = _AVATAR_PALETTE[sum(ord(c) for c in username) % len(_AVATAR_PALETTE)]
    font_size = max(9, round(size * 0.42))
    style = (
        f"width:{size}px;height:{size}px;font-size:{font_size}px;"
        f"background:color-mix(in srgb, {color} 18%, transparent);color:{color};border-color:{color}"
    )
    return f'<span class="avatar" style="{style}" title="{_esc(username)}">{_esc(_initials(username))}</span>'


# Inline SVG favicon — the teal "s." wordmark, no file to serve, no CDN.
_FAVICON = (
    "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E"
    "%3Crect width='16' height='16' rx='3' fill='%23191f26'/%3E"
    "%3Ctext x='8' y='12' font-size='11' font-family='monospace' font-weight='bold' "
    "text-anchor='middle' fill='%2346a3a0'%3Es%3C/text%3E%3C/svg%3E"
)

# Runs synchronously in <head>, before anything paints, so a returning visitor's
# saved theme/density/sidebar state applies on the very first frame (no flash
# of the wrong theme) — everything here is plain inline HTML/CSS, so there's
# no separate stylesheet fetch to race against anyway.
_THEME_INIT_SCRIPT = (
    "<script>(function(){try{"
    "var r=document.documentElement;"
    "var t=localStorage.getItem('sift-theme');"
    "if(t==='light'||t==='dark')r.setAttribute('data-theme',t);"
    "if(localStorage.getItem('sift-density')==='compact')r.setAttribute('data-density','compact');"
    "if(localStorage.getItem('sift-sidebar')==='collapsed')r.setAttribute('data-sidebar','collapsed');"
    "}catch(e){}})();</script>"
)


def page(title, body):
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        + _THEME_INIT_SCRIPT
        + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        + f"<link rel=\"icon\" href=\"{_FAVICON}\">"
        + "<title>" + _esc(title) + "</title><style>" + CSS + "</style></head>"
        + "<body>" + body + "</body></html>"
    )


# Shared chrome behaviour: theme/density/sidebar toggles, the mobile nav
# drawer, the "?" shortcuts modal, auto-hiding success toasts, and the async
# sidebar badge counts. Included on every authenticated page and on the bare
# (login) shell; every lookup is null-guarded so it's harmless when a given
# page doesn't have that control.
_CHROME_SCRIPT = """
<script>(function(){
  var root = document.documentElement;

  var themeBtn = document.getElementById('theme-toggle');
  themeBtn && themeBtn.addEventListener('click', function(){
    var light = root.getAttribute('data-theme') === 'light'
      || (!root.getAttribute('data-theme') && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
    var next = light ? 'dark' : 'light';
    root.setAttribute('data-theme', next);
    try { localStorage.setItem('sift-theme', next); } catch (e) {}
  });

  var densityBtn = document.getElementById('density-toggle');
  densityBtn && densityBtn.addEventListener('click', function(){
    var compact = root.getAttribute('data-density') === 'compact';
    if (compact) { root.removeAttribute('data-density'); } else { root.setAttribute('data-density', 'compact'); }
    try { localStorage.setItem('sift-density', compact ? 'comfortable' : 'compact'); } catch (e) {}
  });

  var collapseBtn = document.getElementById('sidebar-collapse');
  collapseBtn && collapseBtn.addEventListener('click', function(){
    var collapsed = root.getAttribute('data-sidebar') === 'collapsed';
    if (collapsed) { root.removeAttribute('data-sidebar'); } else { root.setAttribute('data-sidebar', 'collapsed'); }
    try { localStorage.setItem('sift-sidebar', collapsed ? 'expanded' : 'collapsed'); } catch (e) {}
  });

  var shell = document.getElementById('app-shell');
  var mobileToggle = document.getElementById('mobile-nav-toggle');
  var sidebarBackdrop = document.getElementById('sidebar-backdrop');
  mobileToggle && shell && mobileToggle.addEventListener('click', function(){ shell.classList.toggle('nav-open'); });
  sidebarBackdrop && shell && sidebarBackdrop.addEventListener('click', function(){ shell.classList.remove('nav-open'); });

  var shortcutsBtn = document.getElementById('shortcuts-trigger');
  var shortcutsBackdrop = document.getElementById('shortcuts-backdrop');
  var shortcutsModal = document.getElementById('shortcuts-modal');
  var shortcutsClose = document.getElementById('shortcuts-close');
  function openShortcuts(){ if (shortcutsBackdrop) shortcutsBackdrop.hidden = false; if (shortcutsModal) shortcutsModal.hidden = false; }
  function closeShortcuts(){ if (shortcutsBackdrop) shortcutsBackdrop.hidden = true; if (shortcutsModal) shortcutsModal.hidden = true; }
  shortcutsBtn && shortcutsBtn.addEventListener('click', openShortcuts);
  shortcutsBackdrop && shortcutsBackdrop.addEventListener('click', closeShortcuts);
  shortcutsClose && shortcutsClose.addEventListener('click', closeShortcuts);
  document.addEventListener('keydown', function(e){
    var tag = e.target.tagName;
    var typing = tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA';
    if (e.key === '?' && !typing) { e.preventDefault(); openShortcuts(); }
    else if (e.key === 'Escape') { closeShortcuts(); }
  });

  document.querySelectorAll('.alert[data-autohide]').forEach(function(el){
    setTimeout(function(){
      el.classList.add('alert-out');
      setTimeout(function(){ el.remove(); }, 300);
    }, 5000);
  });

  var badgeQueue = document.getElementById('badge-queue');
  var badgeMine = document.getElementById('badge-mine');
  if (badgeQueue || badgeMine) {
    fetch('/api/counts').then(function(r){ return r.json(); }).then(function(d){
      if (badgeQueue) {
        var n = (d.escalate || 0) + (d.review || 0);
        if (n > 0) { badgeQueue.textContent = n; badgeQueue.hidden = false; }
      }
      if (badgeMine && d.mine) { badgeMine.textContent = d.mine; badgeMine.hidden = false; }
    }).catch(function(){});
  }
})();</script>
"""

_CMDK_JS_TEMPLATE = """
<script>(function(){
  var COMMANDS = __COMMANDS_JSON__;
  var trigger = document.getElementById('cmdk-trigger');
  var backdrop = document.getElementById('cmdk-backdrop');
  var panel = document.getElementById('cmdk');
  var input = document.getElementById('cmdk-input');
  var resultsEl = document.getElementById('cmdk-results');
  if (!panel || !input || !resultsEl) return;
  var flat = [];
  var sel = -1;
  var reqId = 0;

  function escapeHtml(s){
    return String(s).replace(/[&<>"']/g, function(c){
      return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];
    });
  }

  function highlight(idx){
    sel = idx;
    resultsEl.querySelectorAll('.cmdk-item').forEach(function(el, i){ el.classList.toggle('sel', i === sel); });
  }

  function draw(groups){
    flat = [];
    var out = '';
    groups.forEach(function(g){
      if (!g.items.length) return;
      out += '<div class="cmdk-group">' + escapeHtml(g.label) + '</div>';
      g.items.forEach(function(it){
        var idx = flat.length;
        flat.push(it);
        out += '<a class="cmdk-item' + (idx === sel ? ' sel' : '') + '" data-idx="' + idx + '" href="' + it.href + '">' + it.html + '</a>';
      });
    });
    resultsEl.innerHTML = out || '<div class="cmdk-empty">No matches</div>';
  }

  function search(query){
    var q = query.trim().toLowerCase();
    var nav = COMMANDS.filter(function(c){ return !q || c.label.toLowerCase().indexOf(q) !== -1; })
      .map(function(c){
        return {href: c.href, html: '<span class="cmdk-label">' + escapeHtml(c.label) + '</span><span class="cmdk-tag">' + escapeHtml(c.group) + '</span>'};
      });
    sel = nav.length ? 0 : -1;
    draw([{label: 'Navigate', items: nav}]);
    if (q.length < 2) return;
    var myReq = ++reqId;
    fetch('/api/search?q=' + encodeURIComponent(q)).then(function(r){ return r.json(); }).then(function(data){
      if (myReq !== reqId) return;
      var alerts = (data.results || []).map(function(a){
        return {
          href: '/alert/' + a.id,
          html: '<span class="cmdk-pill v-' + a.verdict.toLowerCase() + '">' + a.verdict + '</span>'
            + '<span class="cmdk-label">' + escapeHtml(a.rule_id || a.rule_desc || ('alert #' + a.id)) + '</span>'
            + '<span class="cmdk-tag">' + escapeHtml(a.target || a.src_ip || '') + '</span>'
        };
      });
      sel = (nav.length || alerts.length) ? 0 : -1;
      draw([{label: 'Navigate', items: nav}, {label: 'Alerts', items: alerts}]);
    }).catch(function(){});
  }

  function open(){
    backdrop.hidden = false;
    panel.hidden = false;
    input.value = '';
    search('');
    input.focus();
  }
  function close(){
    backdrop.hidden = true;
    panel.hidden = true;
  }

  trigger && trigger.addEventListener('click', open);
  backdrop.addEventListener('click', close);
  input.addEventListener('input', function(){ search(input.value); });
  resultsEl.addEventListener('mousemove', function(e){
    var item = e.target.closest ? e.target.closest('.cmdk-item') : null;
    if (!item) return;
    highlight(parseInt(item.dataset.idx, 10));
  });
  document.addEventListener('keydown', function(e){
    var mod = e.ctrlKey || e.metaKey;
    if (mod && (e.key === 'k' || e.key === 'K')) {
      e.preventDefault();
      panel.hidden ? open() : close();
      return;
    }
    if (panel.hidden) return;
    if (e.key === 'Escape') { close(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); highlight(Math.min(flat.length - 1, sel + 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); highlight(Math.max(0, sel - 1)); }
    else if (e.key === 'Enter') { var it = flat[sel]; if (it) location.href = it.href; }
  });
})();</script>
"""


def _cmdk_html(username=None, is_admin=False):
    commands = [
        {"label": "Go to Queue", "href": "/", "group": "Page"},
        {"label": "Go to Cases", "href": "/cases", "group": "Page"},
        {"label": "Go to Metrics", "href": "/metrics", "group": "Page"},
    ]
    if username:
        commands += [
            {"label": "Go to My queue", "href": "/me", "group": "Page"},
            {"label": "Go to Account", "href": "/account", "group": "Page"},
        ]
    if is_admin:
        commands += [
            {"label": "Go to Audit", "href": "/audit", "group": "Page"},
            {"label": "Go to Users", "href": "/users", "group": "Page"},
        ]
    commands += [
        {"label": "Filter: Escalate", "href": "/?verdict=ESCALATE", "group": "Filter"},
        {"label": "Filter: Review", "href": "/?verdict=REVIEW", "group": "Filter"},
        {"label": "Filter: Junk", "href": "/?verdict=JUNK", "group": "Filter"},
        {"label": "Filter: Snoozed", "href": "/?snoozed=1", "group": "Filter"},
        {"label": "Filter: Unassigned", "href": "/?assigned=none", "group": "Filter"},
        {"label": "Export CSV", "href": "/export.csv", "group": "Action"},
    ]
    script = _CMDK_JS_TEMPLATE.replace("__COMMANDS_JSON__", json.dumps(commands))
    return (
        '<div class="modal-backdrop" id="cmdk-backdrop" hidden></div>'
        '<div class="cmdk" id="cmdk" role="dialog" aria-modal="true" aria-label="Command palette" hidden>'
        '<div class="cmdk-input-row">' + _icon("search", 18)
        + '<input type="text" id="cmdk-input" placeholder="Search alerts, or jump to a page…" '
          'autocomplete="off" spellcheck="false"><kbd>Esc</kbd></div>'
        '<div class="cmdk-results" id="cmdk-results"></div>'
        "</div>" + script
    )


_SHORTCUT_GROUPS = (
    ("Navigate", (("j", "next row / alert"), ("k", "previous row / alert"),
                  ("Enter", "open selected"), ("b", "back to queue"))),
    ("Triage", (("t", "confirm real threat"), ("f", "mark false alarm"))),
    ("Search", (("/", "focus the queue search"), ("Ctrl K", "open command palette"), ("?", "toggle this help"))),
)


def _shortcuts_modal_html():
    groups = "".join(
        '<div class="shortcut-group"><h3>' + _esc(label) + "</h3>"
        + "".join(f'<div class="shortcut-row"><kbd>{_esc(k)}</kbd><span>{_esc(desc)}</span></div>' for k, desc in rows)
        + "</div>"
        for label, rows in _SHORTCUT_GROUPS
    )
    return (
        '<div class="modal-backdrop" id="shortcuts-backdrop" hidden></div>'
        '<div class="modal" id="shortcuts-modal" role="dialog" aria-modal="true" aria-label="Keyboard shortcuts" hidden>'
        '<div class="modal-head"><h2>Keyboard shortcuts</h2>'
        '<button class="icon-btn" id="shortcuts-close" type="button" aria-label="Close">' + _icon("x", 16) + "</button></div>"
        f'<div class="modal-body">{groups}</div>'
        "</div>"
    )


# ---------------------------------------------------------------------------
# App shell — sidebar nav + topbar, wrapping every authenticated page.
# ---------------------------------------------------------------------------
_NAV_ITEMS = (
    ("queue", "/", "inbox", "Queue", "badge-queue"),
    ("cases", "/cases", "folder", "Cases", None),
    ("metrics", "/metrics", "bar-chart", "Metrics", None),
)
_ADMIN_NAV_ITEMS = (
    ("audit", "/audit", "list", "Audit", None),
    ("users", "/users", "users", "Users", None),
)


def _nav_link(key, href, icon, label, active, badge_id=None):
    cls = "side-link active" if key == active else "side-link"
    badge = f'<span class="side-badge" id="{badge_id}" hidden></span>' if badge_id else ""
    return f'<a class="{cls}" href="{href}">{_icon(icon, 18)}<span class="side-label">{label}</span>{badge}</a>'


def _sidebar_html(active, username=None, is_admin=False, my_open_n=0, csrf_token=""):
    items = "".join(_nav_link(k, h, i, l, active, b) for k, h, i, l, b in _NAV_ITEMS)

    me_link = ""
    if username:
        cls = "side-link active" if active == "me" else "side-link"
        badge_attr = "" if my_open_n else " hidden"
        badge = f'<span class="side-badge" id="badge-mine"{badge_attr}>{my_open_n or ""}</span>'
        me_link = f'<a class="{cls}" href="/me">{_icon("user", 18)}<span class="side-label">My queue</span>{badge}</a>'

    admin_items = ""
    if is_admin:
        admin_items = (
            '<div class="side-sep"><span class="side-label">Admin</span></div>'
            + "".join(_nav_link(k, h, i, l, active, b) for k, h, i, l, b in _ADMIN_NAV_ITEMS)
        )

    account = ""
    if username:
        acct_cls = "side-link account-link active" if active == "account" else "side-link account-link"
        account = (
            f'<a class="{acct_cls}" href="/account">{_avatar_html(username, 20)}'
            f'<span class="side-label">{_esc(username)}</span></a>'
            '<form method="post" action="/logout" class="side-signout-form">'
            f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
            f'<button type="submit" class="side-link" title="Sign out">{_icon("logout", 18)}'
            '<span class="side-label">Sign out</span></button></form>'
        )

    return (
        '<aside class="sidebar" id="sidebar">'
        '<div class="sidebar-top">'
        '<a class="wordmark" href="/"><span class="side-label">si<b>ft</b>.</span>'
        '<span class="wordmark-mini">s.</span></a>'
        '<button class="icon-btn sidebar-collapse" id="sidebar-collapse" type="button" '
        'title="Collapse sidebar" aria-label="Collapse sidebar">' + _icon("chevron-left", 16) + "</button>"
        "</div>"
        f'<nav class="side-nav">{items}{me_link}{admin_items}</nav>'
        '<div class="sidebar-bottom">'
        '<button class="side-link cmdk-trigger" id="cmdk-trigger" type="button">'
        + _icon("search", 18) + '<span class="side-label">Search…</span><kbd class="side-kbd">Ctrl K</kbd></button>'
        '<button class="side-link" id="density-toggle" type="button" title="Toggle row density">'
        + _icon("rows", 18, "icon-comfortable") + _icon("rows-compact", 18, "icon-compact")
        + '<span class="side-label">Density</span></button>'
        '<button class="side-link" id="theme-toggle" type="button" title="Toggle theme">'
        + _icon("sun", 18, "icon-sun") + _icon("moon", 18, "icon-moon")
        + '<span class="side-label">Theme</span></button>'
        '<button class="side-link" id="shortcuts-trigger" type="button" title="Keyboard shortcuts">'
        + _icon("keyboard", 18) + '<span class="side-label">Shortcuts</span><kbd class="side-kbd">?</kbd></button>'
        + account
        + "</div>"
        "</aside>"
    )


def _topbar_html(title, subtitle="", actions=""):
    sub = f'<p class="topbar-subtitle">{subtitle}</p>' if subtitle else ""
    act = f'<div class="topbar-actions">{actions}</div>' if actions else ""
    return (
        '<header class="topbar"><div class="topbar-inner">'
        '<button class="icon-btn mobile-nav-toggle" id="mobile-nav-toggle" type="button" aria-label="Open menu">'
        + _icon("menu", 20) + "</button>"
        f'<div class="topbar-title"><h1>{_esc(title)}</h1>{sub}</div>'
        f"{act}"
        "</div></header>"
    )


def _layout(title, active, content, username=None, is_admin=False, my_open_n=0, csrf_token="",
            page_title=None, subtitle="", actions=""):
    shell = (
        '<div class="app-shell" id="app-shell">'
        + _sidebar_html(active, username, is_admin, my_open_n, csrf_token)
        + '<div class="sidebar-backdrop" id="sidebar-backdrop"></div>'
        + '<div class="app-main">'
        + _topbar_html(page_title or title, subtitle, actions)
        + f'<main class="content">{content}</main>'
        + "</div></div>"
        + _cmdk_html(username, is_admin)
        + _shortcuts_modal_html()
        + _CHROME_SCRIPT
    )
    return page(title, shell)


def _bare_shell(inner):
    return (
        '<div class="bare-shell"><div class="bare-top">'
        '<a class="wordmark" href="/">si<b>ft</b>.</a>'
        '<span class="tagline">transparent alert triage</span>'
        '<button class="icon-btn bare-theme-toggle" id="theme-toggle" type="button" title="Toggle theme">'
        + _icon("sun", 16, "icon-sun") + _icon("moon", 16, "icon-moon") + "</button>"
        "</div>"
        f'<div class="bare-content">{inner}</div>'
        "</div>" + _CHROME_SCRIPT
    )


def _banner(error=None, notice=None):
    if error:
        return (
            '<div class="alert alert-error">' + _icon("alert-triangle", 16)
            + f"<span>{_esc(error)}</span>"
            '<button type="button" class="alert-close" onclick="this.closest(\'.alert\').remove()" '
            'aria-label="Dismiss">' + _icon("x", 14) + "</button></div>"
        )
    if notice:
        return (
            '<div class="alert alert-success" data-autohide>' + _icon("check", 16)
            + f"<span>{_esc(notice)}</span>"
            '<button type="button" class="alert-close" onclick="this.closest(\'.alert\').remove()" '
            'aria-label="Dismiss">' + _icon("x", 14) + "</button></div>"
        )
    return ""


AGE_OPTIONS = [
    ("", "Any age"),
    ("1", "Older than 1h"),
    ("24", "Older than 24h"),
    ("168", "Older than 7d"),
]


def _alert_row_html(a, href):
    vc = VERDICT_CLASS.get(a["verdict"], "")
    desc = _esc(a["rule_desc"] or "")
    owner = ""
    if a.get("assigned_to"):
        owner = (f'<div class="owner">{_avatar_html(a["assigned_to"], 15)}'
                 f'<span class="owner-tag">@{_esc(a["assigned_to"])}</span></div>')
    return (
        f'<tr class="{vc}" data-href="{href}" onclick="location.href=\'{href}\'" style="cursor:pointer">'
        f'<td class="check" onclick="event.stopPropagation()">'
        f'<label class="check-target"><input type="checkbox" name="ids" value="{a["id"]}"></label></td>'
        f'<td class="time" data-label="Time">{_fmt_time(a["received_at"])}</td>'
        f'<td class="mono" data-label="Source">{_esc(a.get("source") or "—")}</td>'
        f'<td class="rule-cell" data-label="Rule"><span class="mono">{_esc(a["rule_id"] or "—")}</span>'
        f'<div class="rule-desc">{desc}</div></td>'
        f'<td class="mono" data-label="Target">{_esc(a["target"] or "—")}</td>'
        f'<td class="mono" data-label="Source IP">{_esc(a["src_ip"] or "—")}</td>'
        f'<td class="num {vc}" data-label="Score">{a["score"]}</td>'
        f'<td data-label="Verdict"><span class="pill {vc}">{_esc(a["verdict"])}</span>{owner}</td>'
        f"</tr>"
    )


def _bulk_actions_html(active_users=None, can_bulk_assign=False, can_bulk_snooze=False):
    """The 'With selected:' action bar shared by the dashboard and case pages
    — real/false-alarm always available, reassign/snooze added when the
    session has those capabilities. Reassign and snooze buttons use
    formaction to submit the same checked ids to a different route without a
    second form (and the checkbox selection) to keep in sync."""
    parts = [
        '<span class="bulk-label">With selected:</span>',
        '<span class="action-group">'
        f'<button class="btn tp" type="submit" name="analyst_verdict" value="true_positive">{_icon("check",14)}Real threat</button>'
        f'<button class="btn fp" type="submit" name="analyst_verdict" value="false_positive">{_icon("x",14)}False alarm</button>'
        "</span>",
    ]
    if can_bulk_assign and active_users:
        options = "".join(
            f'<option value="{_esc(u["username"])}">{_esc(u["username"])}</option>' for u in active_users
        )
        parts.append(
            '<span class="action-group">'
            '<select name="username" title="reassign to">'
            '<option value="">reassign to…</option>' + options + "</select>"
            '<button class="btn" type="submit" formaction="/bulk-assign">Reassign</button>'
            "</span>"
        )
    if can_bulk_snooze:
        parts.append(
            '<span class="action-group">'
            '<input type="text" name="reason" placeholder="snooze reason (optional)">'
            '<select name="hours" title="snooze for">'
            '<option value="1">1h</option><option value="4">4h</option>'
            '<option value="24" selected>24h</option><option value="168">7d</option></select>'
            f'<button class="btn" type="submit" formaction="/bulk-snooze">{_icon("clock",14)}Snooze</button>'
            "</span>"
        )
    return '<div class="bulk-actions">' + "".join(parts) + "</div>"


def render_dashboard(alerts, counts, active_filter, q=None, snoozed=False, age=None, snoozed_n=0, username=None, csrf_token="", is_admin=False, page_n=1, has_next=False, assigned=None, my_open_n=0, saved_filters=None, active_users=None, can_bulk_assign=False, can_bulk_snooze=False):
    chips = []
    chip_defs = [
        (None, "all", sum(counts.values()), ""),
        ("ESCALATE", "escalate", counts["ESCALATE"], "escalate"),
        ("REVIEW", "review", counts["REVIEW"], "review"),
        ("JUNK", "junk", counts["JUNK"], "junk"),
    ]
    for value, label, n, cls in chip_defs:
        href = _qs(verdict=value)
        active = " active" if (not snoozed and not assigned and active_filter == value) else ""
        chips.append(
            f'<a class="chip {cls}{active}" href="{href}">'
            f'<span class="n">{n}</span> {label}</a>'
        )
    chips.append(
        f'<a class="chip snoozed{" active" if snoozed else ""}" href="{_qs(snoozed="1")}">'
        f'<span class="n">{snoozed_n}</span> snoozed</a>'
    )
    if username:
        chips.append(
            f'<a class="chip{" active" if assigned == "me" else ""}" href="{_qs(assigned="me")}">'
            f'<span class="n">{my_open_n}</span> mine</a>'
        )
        chips.append(
            f'<a class="chip{" active" if assigned == "none" else ""}" href="{_qs(assigned="none")}">'
            f'unassigned</a>'
        )

    age_str = str(age) if age else ""
    clear_href = _qs(verdict=active_filter, snoozed="1" if snoozed else None,
                     assigned=assigned)
    hidden = ""
    if active_filter:
        hidden += f'<input type="hidden" name="verdict" value="{_esc(active_filter)}">'
    if snoozed:
        hidden += '<input type="hidden" name="snoozed" value="1">'
    if assigned:
        hidden += f'<input type="hidden" name="assigned" value="{_esc(assigned)}">'
    age_select = "<select name=\"age\">" + "".join(
        f'<option value="{v}"{" selected" if v == age_str else ""}>{_esc(label)}</option>'
        for v, label in AGE_OPTIONS
    ) + "</select>"
    search = (
        '<form class="search" method="get" action="/">'
        + hidden
        + '<input type="search" name="q" placeholder="filter by rule, target, IP, user…"'
        + f' value="{_esc(q or "")}">'
        + age_select
        + '<button class="btn" type="submit">Filter</button>'
        + (f'<a class="clear" href="{clear_href}">clear</a>' if (q or age) else "")
        + "</form>"
    )

    filter_qs = _filter_qs(active_filter, q, snoozed, age, assigned)
    detail_suffix = f"?{filter_qs}" if filter_qs else ""
    export_link = f'<a class="btn" href="/export.csv{"?" + filter_qs if filter_qs else ""}">{_icon("download",14)}Export CSV</a>'

    saved_views = ""
    if username:
        csrf_input_sf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
        view_chips = "".join(
            '<span class="chip saved-view">'
            f'<a href="/?{sf["querystring"]}">{_esc(sf["name"])}</a>'
            f'<form class="del-form" method="post" action="/saved-filters/{sf["id"]}/delete"'
            ' onsubmit="return confirm(\'Delete this saved view?\')">'
            + csrf_input_sf
            + '<button class="del" type="submit" title="delete this view">&times;</button>'
              "</form></span>"
            for sf in (saved_filters or [])
        )
        save_form = ""
        if filter_qs:
            save_hidden = "".join(
                f'<input type="hidden" name="{k}" value="{_esc(v)}">'
                for k, v in urllib.parse.parse_qsl(filter_qs)
            )
            save_form = (
                '<form class="save-view" method="post" action="/saved-filters">'
                + csrf_input_sf + save_hidden
                + '<input type="text" name="name" placeholder="name this view" maxlength="60" required>'
                  '<button class="btn" type="submit">Save view</button></form>'
            )
        if view_chips or save_form:
            saved_views = f'<div class="saved-views">{view_chips}{save_form}</div>'

    if alerts:
        rows = []
        for a in alerts:
            href = f"/alert/{a['id']}{detail_suffix}"
            rows.append(_alert_row_html(a, href))
        bulk_hidden = ""
        if active_filter:
            bulk_hidden += f'<input type="hidden" name="verdict" value="{_esc(active_filter)}">'
        if q:
            bulk_hidden += f'<input type="hidden" name="q" value="{_esc(q)}">'
        if snoozed:
            bulk_hidden += '<input type="hidden" name="snoozed" value="1">'
        if age:
            bulk_hidden += f'<input type="hidden" name="age" value="{_esc(age)}">'
        if assigned:
            bulk_hidden += f'<input type="hidden" name="assigned" value="{_esc(assigned)}">'
        csrf_input = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
        table = (
            '<form class="bulk-form" method="post" action="/bulk-feedback">'
            + csrf_input + bulk_hidden
            + '<div class="table-wrap"><table class="alerts-table"><thead><tr>'
            '<th class="check"><label class="check-target"><input type="checkbox" id="select-all" title="select all"></label></th>'
            "<th>Time</th><th>Source</th><th>Rule</th><th>Target</th><th>Source IP</th>"
            "<th style=\"text-align:right\">Score</th><th>Verdict</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
            + _bulk_actions_html(active_users, can_bulk_assign, can_bulk_snooze)
            + "<script>"
            "document.getElementById('select-all').addEventListener('change',function(e){"
            "document.querySelectorAll('input[name=\"ids\"]').forEach(function(c){c.checked=e.target.checked;});"
            "});"
            "(function(){"
            "var rows=Array.prototype.slice.call(document.querySelectorAll('tbody tr'));"
            "var i=-1;"
            "function focus(n){"
            "if(rows[i])rows[i].classList.remove('focused');"
            "i=Math.max(0,Math.min(rows.length-1,n));"
            "rows[i].classList.add('focused');"
            "rows[i].scrollIntoView({block:'nearest'});"
            "}"
            "document.addEventListener('keydown',function(e){"
            "var t=e.target.tagName;"
            "if(t==='INPUT'||t==='SELECT'||t==='TEXTAREA'){if(e.key==='Escape')e.target.blur();return;}"
            "if(e.key==='j'||e.key==='ArrowDown'){e.preventDefault();focus(i+1);}"
            "else if(e.key==='k'||e.key==='ArrowUp'){e.preventDefault();focus(i-1);}"
            "else if(e.key==='Enter'||e.key==='o'){if(i>=0)location.href=rows[i].dataset.href;}"
            "else if(e.key==='/'){e.preventDefault();var s=document.querySelector('input[name=q]');if(s)s.focus();}"
            "});"
            "})();"
            "</script>"
            "</form>"
        )
    elif snoozed:
        msg = "No snoozed alerts match this filter." if (q or age) else "Nothing snoozed right now."
        table = (
            '<div class="table-wrap"><div class="empty">' + _icon("clock", 26) + f'<div>{msg}</div><br>'
            "Alerts you snooze from their detail page reappear here until they wake up."
            "</div></div>"
        )
    elif q or active_filter or age:
        table = (
            '<div class="table-wrap"><div class="empty">' + _icon("search", 26)
            + '<div>No alerts match this filter.</div><br>'
            f'Try <a href="{clear_href}" style="color:var(--accent)">clearing the search</a>'
            + (f' or the <code>{_esc(active_filter)}</code> filter' if active_filter else "")
            + "</div></div>"
        )
    else:
        table = (
            '<div class="table-wrap"><div class="empty">' + _icon("inbox", 26)
            + "<div>No alerts yet.</div><br>"
            "Point Wazuh at <code>POST /webhook/wazuh</code>, or try<br>"
            "<code>python3 send_sample.py sample_alerts/real_attack.json</code>"
            "</div></div>"
        )

    pager = ""
    if page_n > 1 or has_next:
        def _page_href(n):
            return _qs(verdict=active_filter, q=q, snoozed="1" if snoozed else None,
                       age=age, assigned=assigned, page=n if n > 1 else None)
        links = []
        if page_n > 1:
            links.append(f'<a class="back" href="{_page_href(page_n - 1)}">&larr; newer</a>')
        links.append(f'<span style="color:var(--faint);font-family:var(--mono);font-size:12px">page {page_n}</span>')
        if has_next:
            links.append(f'<a class="back" href="{_page_href(page_n + 1)}">older &rarr;</a>')
        pager = ('<div style="display:flex;gap:16px;justify-content:center;margin-top:16px">'
                 + "".join(links) + "</div>")

    toolbar = ('<div class="toolbar"><div class="chips">' + "".join(chips) + "</div>"
               + '<div class="search-row">' + search + "</div></div>")
    content = toolbar + saved_views + table + pager
    total = sum(counts.values())
    return _layout(
        "sift — triage queue", "queue", content,
        username=username, is_admin=is_admin, my_open_n=my_open_n, csrf_token=csrf_token,
        page_title="Triage queue", subtitle=f"{total} alerts total &middot; {counts['ESCALATE']} awaiting escalation",
        actions=export_link,
    )


_VERDICT_RANK = {"ESCALATE": 0, "REVIEW": 1, "JUNK": 2}
DIMENSION_LABEL = {"user": "source user", "ip": "source IP", "target": "target"}


def render_cases(cases, username=None, is_admin=False):
    if cases:
        rows = []
        for c in cases:
            vc = VERDICT_CLASS.get(c["rollup_verdict"], "")
            href = f"/case/{c['dimension']}/{urllib.parse.quote(str(c['value']), safe='')}"
            rows.append(
                f'<tr class="{vc}" data-href="{href}" onclick="location.href=\'{href}\'" style="cursor:pointer">'
                f'<td class="mono" data-label="Shared on">{_esc(DIMENSION_LABEL.get(c["dimension"], c["dimension"]))}</td>'
                f'<td class="mono" data-label="Value">{_esc(c["value"])}</td>'
                f'<td class="num" data-label="Alerts">{c["count"]}</td>'
                f'<td class="time" data-label="Latest">{_fmt_time(c["latest"])}</td>'
                f'<td data-label="Verdict"><span class="pill {vc}">{_esc(c["rollup_verdict"])}</span></td>'
                f'<td class="mono" data-label="E / R / J">{c["escalate_n"]}/{c["review_n"]}/{c["junk_n"]}</td>'
                f"</tr>"
            )
        table = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Shared on</th><th>Value</th><th style=\"text-align:right\">Alerts</th>"
            "<th>Latest</th><th>Verdict</th><th>E / R / J</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        )
    else:
        table = (
            '<div class="table-wrap"><div class="empty">' + _icon("folder", 26)
            + "<div>No cases right now.</div><br>"
            f"A case appears once <code>{config.CASE_MIN_ALERTS}+</code> alerts share a "
            "source user, source IP, or target within the last "
            f"<code>{config.CASE_WINDOW_HOURS}h</code>."
            "</div></div>"
        )
    content = '<p class="panel-label">Related activity worth triaging together</p>' + table
    return _layout(
        "sift — cases", "cases", content,
        username=username, is_admin=is_admin,
        page_title="Cases",
    )


def render_case(dimension, value, alerts, username=None, csrf_token="", is_admin=False, can_assign=False, can_close=False, case=None, active_users=None, can_bulk_assign=False, can_bulk_snooze=False):
    case = case or {}
    case_status = case.get("status", "open")
    rollup = min((a["verdict"] for a in alerts), key=lambda v: _VERDICT_RANK.get(v, 2)) if alerts else "JUNK"
    vc = VERDICT_CLASS.get(rollup, "")
    label = DIMENSION_LABEL.get(dimension, dimension)
    case_path = f"{dimension}/{urllib.parse.quote(str(value), safe='')}"
    csrf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'

    claim_all = ""
    if can_assign and username and case_status != "closed":
        claim_all = (
            f'<form method="post" action="/case/{case_path}/claim" style="display:inline">'
            + csrf + '<button class="btn" type="submit">Claim all</button></form>'
        )

    assign_form = ""
    if can_assign and active_users and case_status != "closed":
        options = "".join(
            f'<option value="{_esc(u["username"])}">{_esc(u["username"])}</option>' for u in active_users
        )
        assign_form = (
            f'<form method="post" action="/case/{case_path}/assign" class="case-assign-form" '
            'style="display:inline-flex;gap:10px;align-items:center">'
            + csrf
            + '<select name="username" title="assign to" required>'
              '<option value="">assign to…</option>' + options + "</select>"
              '<button class="btn" type="submit">Assign</button></form>'
        )

    close_controls = ""
    if can_close and case_status != "closed":
        close_controls = (
            f'<form method="post" action="/case/{case_path}/close" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">'
            + csrf +
            '<button class="btn tp" type="submit" name="analyst_verdict" value="true_positive">Close: real threat</button>'
            '<button class="btn fp" type="submit" name="analyst_verdict" value="false_positive">Close: false alarm</button>'
            "</form>"
        )

    status_pill = f' <span class="pill {"muted" if case_status == "closed" else vc}">case {_esc(case_status)}</span>'
    case_assignee = (
        f' &middot; case assigned to <span class="who">@{_esc(case["assigned_to"])}</span>'
        if case.get("assigned_to") else ""
    )

    reopen_banner = ""
    if case_status == "closed" and alerts and case.get("closed_at"):
        newest = max(a["received_at"] for a in alerts)
        if newest > case["closed_at"]:
            reopen_form = ""
            if can_assign:
                reopen_form = (
                    f'<form method="post" action="/case/{case_path}/reopen" style="display:inline;margin-left:10px">'
                    + csrf + '<button class="btn" type="submit">Reopen case</button></form>'
                )
            reopen_banner = (
                '<div class="alert alert-error" style="align-items:flex-start">' + _icon("alert-triangle", 16)
                + "<span>New alerts have arrived since this case was closed &mdash; they keep their own "
                  "verdict, never the closed case's." + reopen_form + "</span></div>"
            )

    notes_html = ""
    if can_assign:
        notes_html = (
            '<div style="margin:16px 0 20px"><p class="panel-label">Notes</p>'
            f'<form method="post" action="/case/{case_path}/notes">'
            + csrf +
            '<textarea name="notes" rows="3" placeholder="Notes for the team…" '
            'style="width:100%;font-family:var(--sans);font-size:13px;padding:10px 12px;'
            'border-radius:var(--ctrl-radius);border:1px solid var(--border);background:var(--surface);'
            f'color:var(--text)">{_esc(case.get("notes") or "")}</textarea>'
            '<button class="btn primary" type="submit" style="margin-top:8px">Save notes</button>'
            "</form></div>"
        )
    elif case.get("notes"):
        notes_html = (
            '<div style="margin:16px 0 20px"><p class="panel-label">Notes</p>'
            f'<div class="decided">{_esc(case["notes"])}</div></div>'
        )

    rows = [_alert_row_html(a, f"/alert/{a['id']}") for a in alerts]
    table = (
        '<form class="bulk-form" method="post" action="/bulk-feedback">'
        + csrf
        + f'<input type="hidden" name="case" value="{_esc(case_path)}">'
        '<div class="table-wrap"><table class="alerts-table"><thead><tr>'
        '<th class="check"><label class="check-target"><input type="checkbox" id="select-all" title="select all"></label></th>'
        "<th>Time</th><th>Source</th><th>Rule</th><th>Target</th><th>Source IP</th>"
        "<th style=\"text-align:right\">Score</th><th>Verdict</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        + _bulk_actions_html(active_users, can_bulk_assign, can_bulk_snooze)
        + "<script>"
        "document.getElementById('select-all').addEventListener('change',function(e){"
        "document.querySelectorAll('input[name=\"ids\"]').forEach(function(c){c.checked=e.target.checked;});"
        "});"
        "</script>"
        "</form>"
    )

    header = (
        f'<div style="margin-bottom:18px;font-size:14px">'
        f'<span class="mono">{_esc(value)}</span> '
        f'<span class="pill {vc}">{_esc(rollup)}</span>'
        + status_pill + case_assignee
        + (f'<div class="form-row" style="margin-top:10px">{claim_all}{assign_form}{close_controls}</div>'
           if (claim_all or assign_form or close_controls) else "")
        + f'<div class="hint" style="margin:8px 0 0">{len(alerts)} alert(s) sharing this {_esc(label)} '
        f'in the last {config.CASE_WINDOW_HOURS}h</div>'
        "</div>"
    )

    content = header + reopen_banner + notes_html + table
    return _layout(
        f"sift — case: {value}", "cases", content,
        username=username, is_admin=is_admin, csrf_token=csrf_token,
        page_title="Case",
        actions='<a class="back" href="/cases">&larr; all cases</a>',
    )


def _attack_url(technique_id):
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def _attack_tags_html(alert):
    try:
        tags = json.loads(alert.get("attack_json") or "[]")
    except (TypeError, ValueError):
        tags = []
    if not tags:
        return ""
    chips = []
    for tag in tags:
        tid = tag.get("id", "")
        name = tag.get("name", "")
        label = f'{_esc(tid)}' + (f' <span class="tname">{_esc(name)}</span>' if name else "")
        chips.append(
            f'<a class="attack-tag" href="{_esc(_attack_url(tid))}" target="_blank" '
            f'rel="noopener noreferrer" title="MITRE ATT&amp;CK {_esc(tid)}">{label}</a>'
        )
    return '<div class="attack-tags">' + "".join(chips) + "</div>"


def _receipt_html(alert):
    receipt = json.loads(alert["receipt_json"])
    lines = []
    enrich_meta = None
    for item in receipt:
        if "_enrich_meta" in item:
            enrich_meta = item["_enrich_meta"]
            continue
        pts = item["points"]
        sign = "+" if pts >= 0 else "-"
        cls = "pos" if pts >= 0 else "neg"
        lines.append(
            '<div class="li">'
            f'<span class="label">{_esc(item["label"])}</span>'
            '<span class="leader"></span>'
            f'<span class="pts {cls}">{sign}{abs(pts)}</span>'
            f'<span class="detail">{_esc(item["detail"])}</span>'
            "</div>"
        )
    if not lines:
        lines.append('<div class="li"><span class="label">No signals fired</span>'
                     '<span class="leader"></span><span class="pts">0</span></div>')

    if enrich_meta:
        parts = []
        if enrich_meta.get("ip_checked"):
            parts.append("AbuseIPDB: checked")
        elif enrich_meta.get("ip_skipped"):
            parts.append(f"AbuseIPDB: skipped ({enrich_meta['ip_skipped']})")
        if enrich_meta.get("hash_checked"):
            parts.append("VirusTotal: checked")
        elif enrich_meta.get("hash_skipped"):
            parts.append(f"VirusTotal: skipped ({enrich_meta['hash_skipped']})")
        if parts:
            lines.append(
                f'<div class="li enrich-meta" style="opacity:.6;font-size:11px;border-top:1px solid #eee;margin-top:4px">'
                f'<span class="label" style="font-style:italic">Enrichment</span>'
                f'<span class="leader"></span>'
                f'<span class="detail">{_esc(" · ".join(parts))}</span>'
                f'</div>'
            )

    score = alert["score"]
    total_sign = "+" if score >= 0 else "-"
    vc = VERDICT_CLASS.get(alert["verdict"], "")
    why = VERDICT_WHY.get(alert["verdict"], "")
    return (
        '<div class="receipt">'
        '<div class="receipt-head"><div class="h">Why this verdict</div>'
        f'<div class="sub">alert #{alert["id"]} &middot; scored on arrival</div></div>'
        + _attack_tags_html(alert)
        + "".join(lines)
        + f'<div class="total"><span>TOTAL</span><span class="pts">{total_sign}{abs(score)}</span></div>'
        + f'<div class="stamp-row"><span class="stamp {vc}">{_esc(alert["verdict"])}'
          f'<span class="why">{why}</span></span></div>'
        + "</div>"
    )


def _facts_html(alert):
    fields = [
        ("Source", alert.get("source")),
        ("Rule", alert["rule_id"]),
        ("Description", alert["rule_desc"]),
        ("Severity (0–15)", alert["rule_level"]),
        ("Target", alert["target"]),
        ("Source IP", alert["src_ip"]),
        ("Source user", alert["src_user"]),
        ("File hash", alert["file_hash"]),
        ("Received", _fmt_time(alert["received_at"])),
    ]
    rows = "".join(
        f"<dt>{_esc(k)}</dt><dd>{_esc(v) if v not in (None, '') else '—'}</dd>"
        for k, v in fields
    )
    return '<div class="facts"><dl>' + rows + "</dl></div>"


def _feedback_html(alert, filter_qs="", csrf_token=""):
    if alert["analyst_verdict"] == "true_positive":
        return ('<div class="feedback"><div class="decided">Marked '
                '<b class="tp">real threat</b> &middot; the rule\'s track record was updated.'
                "</div></div>")
    if alert["analyst_verdict"] == "false_positive":
        return ('<div class="feedback"><div class="decided">Marked '
                '<b class="fp">false alarm</b> &middot; this rule will be trusted less next time.'
                "</div></div>")
    aid = alert["id"]
    hidden = f'<input type="hidden" name="from" value="{_esc(filter_qs)}">' if filter_qs else ""
    csrf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
    return (
        '<div class="feedback"><p class="panel-label">Your call teaches sift</p>'
        f'<form method="post" action="/alert/{aid}/feedback">'
        + csrf + hidden
        + f'<button class="btn tp" name="verdict" value="true_positive">{_icon("check",14)}Confirm real threat<kbd>t</kbd></button>'
        f'<button class="btn fp" name="verdict" value="false_positive">{_icon("x",14)}Mark false alarm<kbd>f</kbd></button>'
        "</form></div>"
    )


def _snooze_html(alert, filter_qs="", csrf_token=""):
    aid = alert["id"]
    csrf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
    hidden = f'<input type="hidden" name="from" value="{_esc(filter_qs)}">' if filter_qs else ""
    snoozed_until = alert.get("snoozed_until")
    active = False
    if snoozed_until:
        try:
            active = dt.datetime.fromisoformat(snoozed_until) > dt.datetime.now()
        except ValueError:
            active = False
    if active:
        reason = alert.get("snooze_reason")
        reason_html = f" &mdash; {_esc(reason)}" if reason else ""
        return (
            '<div class="snooze">'
            f'<div class="decided">Snoozed until <b>{_esc(_fmt_time(snoozed_until))}</b>'
            f" &mdash; hidden from the queue until then.{reason_html}</div>"
            f'<form method="post" action="/alert/{aid}/unsnooze">'
            + csrf + hidden
            + '<button class="btn" type="submit">Wake now</button>'
            "</form></div>"
        )
    return (
        '<div class="snooze"><p class="panel-label">Snooze</p>'
        f'<form method="post" action="/alert/{aid}/snooze">'
        + csrf + hidden
        + '<input type="text" name="reason" placeholder="reason (optional)">'
        '<span class="action-group">'
        '<button class="btn" name="hours" value="1">1h</button>'
        '<button class="btn" name="hours" value="4">4h</button>'
        '<button class="btn" name="hours" value="24">24h</button>'
        '<button class="btn" name="hours" value="168">7d</button>'
        "</span>"
        "</form></div>"
    )


def _assign_html(alert, filter_qs="", csrf_token="", username=None, can_assign=False, active_users=None):
    """Claim / unclaim / assign-to-anyone controls next to the feedback form.
    Ownership is soft — anyone with the assign capability can take over or
    hand the alert to a specific analyst without claiming it themselves
    first, and every change is audited."""
    owner = alert.get("assigned_to")
    aid = alert["id"]
    csrf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
    hidden = f'<input type="hidden" name="from" value="{_esc(filter_qs)}">' if filter_qs else ""

    assign_form = ""
    if can_assign and active_users:
        options = "".join(
            f'<option value="{_esc(u["username"])}">{_esc(u["username"])}</option>' for u in active_users
        )
        assign_form = (
            f'<form method="post" action="/alert/{aid}/assign" style="display:inline-flex;gap:10px;align-items:center">'
            + csrf + hidden
            + '<select name="username" title="assign to" required>'
              '<option value="">assign to…</option>' + options + "</select>"
              '<button class="btn" type="submit">Assign</button></form>'
        )

    if owner:
        since = _fmt_time(alert.get("assigned_at")) if alert.get("assigned_at") else ""
        status = (f'{_avatar_html(owner, 20)} Assigned to <span class="who">@{_esc(owner)}</span>'
                  + (f" &middot; {_esc(since)}" if since else ""))
        buttons = ""
        if can_assign:
            buttons = (
                f'<form method="post" action="/alert/{aid}/unclaim" style="display:inline">'
                + csrf + hidden + '<button class="btn" type="submit">Unclaim</button></form>'
            )
            if owner != username:
                buttons += (
                    f'<form method="post" action="/alert/{aid}/claim" style="display:inline">'
                    + csrf + hidden + '<button class="btn" type="submit">Take over</button></form>'
                )
        row = buttons + assign_form
        row = f'<div class="form-row">{row}</div>' if row else ""
        return (
            '<div class="snooze"><p class="panel-label">Assignment</p>'
            f'<div class="decided" style="margin-bottom:12px;display:flex;align-items:center;gap:8px">{status}</div>{row}</div>'
        )
    if not can_assign:
        return ""
    claim_form = (
        f'<form method="post" action="/alert/{aid}/claim" style="display:inline">'
        + csrf + hidden
        + '<button class="btn" type="submit">Claim</button></form>'
    )
    return (
        '<div class="snooze"><p class="panel-label">Assignment</p>'
        f'<div class="form-row">{claim_form}{assign_form}</div></div>'
    )


# Friendly labels for the audit timeline. Anything unlisted renders as its
# raw event_type, so new event kinds appear without a views change.
_EVENT_LABELS = {
    "alert_ingested": "Alert received",
    "alert_scored": "Scored",
    "feedback_true_positive": "Confirmed real threat",
    "feedback_false_positive": "Marked false alarm",
    "verdict_overturned": "Verdict overturned",
    "snoozed": "Snoozed",
    "unsnoozed": "Woken from snooze",
    "claimed": "Claimed",
    "unclaimed": "Unclaimed",
    "reassigned": "Reassigned",
    "case_claimed": "Case claimed",
    "notification_sent": "Notification sent",
    "notification_failed": "Notification failed",
    "login_success": "Signed in",
    "login_failed": "Failed sign-in",
    "login_rate_limited": "Sign-in rate limited",
    "login_locked_out": "Locked-out sign-in attempt",
    "account_locked": "Account locked",
    "access_denied": "Access denied",
    "user_created": "User created",
    "user_deleted": "User deleted",
    "user_deactivated": "User deactivated",
    "user_reactivated": "User reactivated",
    "user_role_changed": "Role changed",
    "user_password_reset": "Password reset",
    "user_password_changed": "Password changed",
    "proxy_user_created": "Proxy user auto-provisioned",
    "scope_added": "Scope added",
    "scope_removed": "Scope removed",
    "webhook_rate_limited": "Webhook rate limited",
}

_EVENT_HOT = {"feedback_true_positive", "feedback_false_positive", "notification_sent"}


def _timeline_html(events):
    if not events:
        return ""
    items = []
    for e in events:
        label = _EVENT_LABELS.get(e["event_type"], e["event_type"])
        detail_bits = []
        if e.get("actor"):
            detail_bits.append(f'<span class="who">{_esc(e["actor"])}</span>')
        if e.get("new_value"):
            detail_bits.append(_esc(e["new_value"]))
        hot = " hot" if e["event_type"] in _EVENT_HOT else ""
        items.append(
            f'<li class="{hot.strip()}"><span class="t">{_esc(_fmt_time(e["created_at"]))}</span>'
            f'{_esc(label)}' + (f' &middot; {" &middot; ".join(detail_bits)}' if detail_bits else "")
            + "</li>"
        )
    return (
        '<div class="timeline"><p class="panel-label">History</p><ol>'
        + "".join(items) + "</ol></div>"
    )


def render_detail(alert, filter_qs="", prev_id=None, next_id=None, username=None, csrf_token="", events=None, can_assign=False, active_users=None):
    raw_pretty = json.dumps(json.loads(alert["raw_json"]), indent=2)
    suffix = f"?{filter_qs}" if filter_qs else ""
    nav = [f'<a class="back" href="/{suffix}">{_icon("chevron-left",14)}back to queue</a>']
    if prev_id:
        nav.append(f'<a class="back" id="prev-link" href="/alert/{prev_id}{suffix}">&uarr; prev</a>')
    if next_id:
        nav.append(f'<a class="back" id="next-link" href="/alert/{next_id}{suffix}">&darr; next</a>')

    vc = VERDICT_CLASS.get(alert["verdict"], "")
    left = (
        _facts_html(alert)
        + _feedback_html(alert, filter_qs, csrf_token=csrf_token)
        + _assign_html(alert, filter_qs, csrf_token=csrf_token,
                       username=username, can_assign=can_assign, active_users=active_users)
        + _snooze_html(alert, filter_qs, csrf_token=csrf_token)
        + _timeline_html(events or [])
        + '<details class="raw"><summary>Raw alert JSON</summary><pre>'
        + _esc(raw_pretty) + "</pre></details>"
    )
    right = '<div><p class="panel-label">Receipt</p>' + _receipt_html(alert) + "</div>"
    left = '<div><p class="panel-label">Alert</p>' + left + "</div>"
    script = (
        "<script>(function(){"
        "function isTyping(t){return t==='INPUT'||t==='SELECT'||t==='TEXTAREA';}"
        "document.addEventListener('keydown',function(e){"
        "if(isTyping(e.target.tagName)){if(e.key==='Escape')e.target.blur();return;}"
        "if(e.key==='t'){var b=document.querySelector('.feedback button[value=\"true_positive\"]');if(b)b.click();}"
        "else if(e.key==='f'){var b2=document.querySelector('.feedback button[value=\"false_positive\"]');if(b2)b2.click();}"
        "else if(e.key==='j'||e.key==='n'||e.key==='ArrowDown'){var nx=document.getElementById('next-link');if(nx)location.href=nx.href;}"
        "else if(e.key==='k'||e.key==='p'||e.key==='ArrowUp'){var pv=document.getElementById('prev-link');if(pv)location.href=pv.href;}"
        "else if(e.key==='b'){location.href='/" + suffix + "';}"
        "});"
        "})();</script>"
    )
    content = f'<div class="pill {vc}" style="margin-bottom:16px">{_esc(alert["verdict"])}</div>' \
              + '<div class="detail">' + left + right + "</div>" + script
    return _layout(
        f"sift — alert #{alert['id']}", "queue", content,
        username=username, csrf_token=csrf_token,
        page_title=f"Alert #{alert['id']}",
        subtitle=_esc(alert.get("rule_desc") or alert.get("rule_id") or ""),
        actions="".join(nav),
    )


_VERDICT_COLORS = (("JUNK", "var(--junk)"), ("REVIEW", "var(--review)"), ("ESCALATE", "var(--escalate)"))


def _volume_chart_svg(daily):
    """Stacked bars, one per day: junk at the base, escalate on top."""
    width, height, pad_top, pad_bottom = 960, 230, 14, 26
    plot_h = height - pad_top - pad_bottom
    n = len(daily) or 1
    max_total = max((d["ESCALATE"] + d["REVIEW"] + d["JUNK"]) for d in daily) if daily else 0
    max_total = max(max_total, 1)
    slot = width / n
    bar_w = min(slot * 0.62, 46)
    parts = [
        f'<line x1="0" y1="{height - pad_bottom}" x2="{width}" y2="{height - pad_bottom}"'
        ' stroke="var(--border)" stroke-width="1"/>',
        f'<text x="4" y="{pad_top + 4}" font-size="10" fill="var(--faint)"'
        f' font-family="var(--mono)">{max_total}/day peak</text>',
    ]
    label_every = max(1, n // 7)
    for i, d in enumerate(daily):
        x = i * slot + (slot - bar_w) / 2
        y = height - pad_bottom
        for key, color in _VERDICT_COLORS:
            v = d[key]
            if not v:
                continue
            h = v / max_total * plot_h
            y -= h
            parts.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{h:.1f}"'
                f' fill="{color}" rx="1.5"><title>{_esc(d["day"])}: {v} {key}</title></rect>'
            )
        if i % label_every == 0 or i == n - 1:
            parts.append(
                f'<text x="{x + bar_w / 2:.1f}" y="{height - 8}" font-size="10"'
                f' fill="var(--faint)" text-anchor="middle" font-family="var(--mono)">'
                f'{_esc(d["day"][5:])}</text>'
            )
    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Alert volume per day">'
        + "".join(parts) + "</svg>"
    )


def _fp_trend_svg(trend):
    """False-alarm share of analyst decisions, per day with decisions."""
    width, height, pad_top, pad_bottom, pad_x = 960, 190, 14, 26, 30
    plot_h = height - pad_top - pad_bottom
    plot_w = width - 2 * pad_x
    n = len(trend)
    parts = []
    for frac, label in ((0.0, "0%"), (0.5, "50%"), (1.0, "100%")):
        y = height - pad_bottom - frac * plot_h
        parts.append(
            f'<line x1="{pad_x}" y1="{y:.1f}" x2="{width - pad_x}" y2="{y:.1f}"'
            ' stroke="var(--border)" stroke-width="1" stroke-dasharray="3,4"/>'
            f'<text x="2" y="{y + 3:.1f}" font-size="10" fill="var(--faint)"'
            f' font-family="var(--mono)">{label}</text>'
        )
    points = []
    for i, d in enumerate(trend):
        rate = (d["fp"] or 0) / d["decided"] if d["decided"] else 0
        x = pad_x + (plot_w * i / (n - 1) if n > 1 else plot_w / 2)
        y = height - pad_bottom - rate * plot_h
        points.append((x, y, d, rate))
    if len(points) > 1:
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y, _, _ in points)
        parts.append(
            f'<polyline points="{path}" fill="none" stroke="var(--accent)" stroke-width="2"/>'
        )
    label_every = max(1, n // 7)
    for i, (x, y, d, rate) in enumerate(points):
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="var(--accent)">'
            f'<title>{_esc(d["day"])}: {d["fp"] or 0}/{d["decided"]} false alarms ({rate:.0%})</title></circle>'
        )
        if i % label_every == 0 or i == n - 1:
            parts.append(
                f'<text x="{x:.1f}" y="{height - 8}" font-size="10" fill="var(--faint)"'
                f' text-anchor="middle" font-family="var(--mono)">{_esc(d["day"][5:])}</text>'
            )
    return (
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="False-alarm rate per day">'
        + "".join(parts) + "</svg>"
    )


def render_metrics(summary, daily, noisy, trend, techniques, username=None, is_admin=False):
    kpis = [
        ("inbox", "", summary["total"], "alerts all-time"),
        ("alert-triangle", "v-escalate", summary["escalate_n"], "escalated"),
        ("clock", "v-review", summary["review_n"], "review"),
        ("folder", "", summary["junk_n"], "junk"),
        ("check", "", summary["decided"], "analyst decisions"),
    ]
    if summary["fp_rate"] is not None:
        kpis.append(("x", "", f'{summary["fp_rate"]:.0%}', "false-alarm rate"))
    kpi_html = "".join(
        f'<div class="kpi-card"><div class="kpi-icon {cls}">{_icon(icon, 18)}</div>'
        f'<div class="kpi-body"><span class="n">{v}</span><span class="l">{label}</span></div></div>'
        for icon, cls, v, label in kpis
    )

    legend = (
        '<div class="legend">'
        + "".join(
            f'<span><span class="swatch" style="background:{color}"></span>{label.title()}</span>'
            for label, color in reversed(_VERDICT_COLORS)
        )
        + "</div>"
    )
    volume = (
        '<p class="panel-label">Alert volume &mdash; last 14 days</p>'
        '<div class="chart-card">' + _volume_chart_svg(daily) + legend + "</div>"
    )

    if trend:
        fp_chart = (
            '<p class="panel-label">False-alarm rate of analyst decisions &mdash; last 30 days</p>'
            '<div class="chart-card">' + _fp_trend_svg(trend) + "</div>"
        )
    else:
        fp_chart = (
            '<p class="panel-label">False-alarm rate of analyst decisions &mdash; last 30 days</p>'
            '<div class="chart-card"><div class="empty" style="padding:30px">'
            "No analyst decisions yet — mark alerts as real threats or false alarms "
            "and the trend appears here.</div></div>"
        )

    if noisy:
        rows = "".join(
            f'<tr><td class="mono" data-label="Rule">{_esc(r["rule_id"])}</td>'
            f'<td data-label="Description"><div class="rule-desc" style="max-width:none">{_esc(r["rule_desc"] or "—")}</div></td>'
            f'<td class="num" data-label="Decisions">{r["total"]}</td>'
            f'<td class="num" data-label="False alarms">{r["fp"]}</td>'
            f'<td class="num" data-label="FP rate">{r["fp"] / r["total"]:.0%}</td>'
            f'<td class="num" data-label="Current penalty">{r["penalty"]:+d}</td></tr>'
            for r in noisy
        )
        noisy_html = (
            '<p class="panel-label">Noisiest rules &mdash; ranked by confirmed false-alarm rate</p>'
            '<div class="table-wrap" style="margin-bottom:26px"><table><thead><tr>'
            "<th>Rule</th><th>Description</th>"
            '<th style="text-align:right">Decisions</th><th style="text-align:right">False alarms</th>'
            '<th style="text-align:right">FP rate</th><th style="text-align:right">Current penalty</th>'
            "</tr></thead><tbody>" + rows + "</tbody></table></div>"
        )
    else:
        noisy_html = (
            '<p class="panel-label">Noisiest rules</p>'
            '<div class="table-wrap" style="margin-bottom:26px"><div class="empty">'
            "No rule has a confirmed false alarm yet. The learning loop starts with "
            "your first <b>Mark false alarm</b> click.</div></div>"
        )

    if techniques:
        rows = "".join(
            f'<tr><td class="mono" data-label="Technique">'
            f'<a href="{_esc(_attack_url(t["id"]))}" target="_blank" rel="noopener noreferrer" '
            f'style="color:var(--accent)">{_esc(t["id"])}</a></td>'
            f'<td data-label="Name">{_esc(t["name"] or "—")}</td>'
            f'<td class="num" data-label="Alerts">{t["count"]}</td></tr>'
            for t in techniques
        )
        attack_html = (
            '<p class="panel-label">MITRE ATT&amp;CK techniques &mdash; last 30 days</p>'
            '<div class="table-wrap"><table><thead><tr>'
            '<th>Technique</th><th>Name</th><th style="text-align:right">Alerts</th>'
            "</tr></thead><tbody>" + rows + "</tbody></table></div>"
        )
    else:
        attack_html = (
            '<p class="panel-label">MITRE ATT&amp;CK techniques &mdash; last 30 days</p>'
            '<div class="table-wrap"><div class="empty">No technique tags yet. Alerts are '
            "tagged automatically from the source's own MITRE data or the rule description."
            "</div></div>"
        )

    content = f'<div class="kpi-grid">{kpi_html}</div>' + volume + fp_chart + noisy_html + attack_html
    return _layout(
        "sift — metrics", "metrics", content,
        username=username, is_admin=is_admin,
        page_title="Metrics",
    )


_INPUT_STYLE = (
    'style="display:block;width:100%;margin-top:6px;padding:10px 12px;'
    'font-family:var(--mono);font-size:14px;background:var(--surface);'
    'border:1px solid var(--border);border-radius:var(--ctrl-radius);color:var(--text)"'
)

_INLINE_INPUT_STYLE = 'class="inline-input"'

_ROLES = ("admin", "analyst", "read_only")


def _role_select(name, selected, style=""):
    opts = "".join(
        f'<option value="{r}"{" selected" if r == selected else ""}>{r}</option>'
        for r in _ROLES
    )
    return f'<select name="{name}" {style or _INLINE_INPUT_STYLE}>{opts}</select>'


def render_me(alerts, username, csrf_token="", is_admin=False, analyst_stat=None):
    """The signed-in user's queue: their open claimed alerts, oldest first."""
    if alerts:
        rows = "".join(_alert_row_html(a, f"/alert/{a['id']}?assigned=me") for a in alerts)
        table = (
            '<div class="table-wrap"><table><thead><tr>'
            '<th class="check"></th>'
            "<th>Time</th><th>Source</th><th>Rule</th><th>Target</th><th>Source IP</th>"
            "<th style=\"text-align:right\">Score</th><th>Verdict</th>"
            "</tr></thead><tbody>" + rows + "</tbody></table></div>"
        )
    else:
        table = (
            '<div class="table-wrap"><div class="empty">' + _icon("user", 26)
            + "<div>Nothing claimed right now.</div><br>"
            "Claim an alert from its detail page and it appears here until you decide it."
            "</div></div>"
        )
    stat_html = ""
    if analyst_stat and analyst_stat["decisions"]:
        stat_html = (
            '<div class="hint" style="margin:0 0 14px">'
            f'Your track record: {analyst_stat["decisions"]} decision(s), '
            f'{analyst_stat["overturned"]} overturned &middot; '
            f'current learning-loop weight {analyst_stat["weight"]:.2f}</div>'
        )
    content = stat_html + table
    return _layout(
        "sift — my queue", "me", content,
        username=username, is_admin=is_admin,
        page_title="My queue",
        subtitle=f"Open alerts assigned to @{_esc(username)}, oldest first",
    )


def render_audit(events, page_n=1, has_next=False, actor="", action="", username=None):
    """Admin audit trail: every event, newest first, with actor/action filters."""
    action_opts = sorted(set(_EVENT_LABELS) | {e["event_type"] for e in events})
    filter_form = (
        '<form class="search" method="get" action="/audit">'
        f'<input type="search" name="actor" placeholder="filter by actor…" value="{_esc(actor)}">'
        '<select name="action"><option value="">any event</option>'
        + "".join(
            f'<option value="{_esc(a)}"{" selected" if a == action else ""}>{_esc(_EVENT_LABELS.get(a, a))}</option>'
            for a in action_opts
        )
        + '</select><button class="btn" type="submit">Filter</button>'
        + ('<a class="clear" href="/audit">clear</a>' if (actor or action) else "")
        + "</form>"
    )
    if events:
        rows = []
        for e in events:
            label = _EVENT_LABELS.get(e["event_type"], e["event_type"])
            alert_cell = (f'<a href="/alert/{e["alert_id"]}" style="color:var(--accent)">#{e["alert_id"]}</a>'
                          if e["alert_id"] else "—")
            change = " &rarr; ".join(_esc(v) for v in (e.get("old_value"), e.get("new_value")) if v)
            rows.append(
                f'<tr><td class="time" data-label="Time">{_fmt_time(e["created_at"])}</td>'
                f'<td data-label="Event">{_esc(label)}</td>'
                f'<td class="mono" data-label="Actor">{_esc(e.get("actor") or "—")}</td>'
                f'<td class="mono" data-label="Alert">{alert_cell}</td>'
                f'<td class="mono" data-label="Detail">{change or "—"}</td></tr>'
            )
        table = (
            '<div class="table-wrap"><table><thead><tr>'
            "<th>Time</th><th>Event</th><th>Actor</th><th>Alert</th><th>Detail</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        )
    else:
        table = ('<div class="table-wrap"><div class="empty">No audit events match.</div></div>')

    pager = ""
    if page_n > 1 or has_next:
        def _page_href(n):
            pairs = [(k, v) for k, v in (("actor", actor), ("action", action)) if v]
            if n > 1:
                pairs.append(("page", str(n)))
            return "/audit" + ("?" + urllib.parse.urlencode(pairs) if pairs else "")
        links = []
        if page_n > 1:
            links.append(f'<a class="back" href="{_page_href(page_n - 1)}">&larr; newer</a>')
        links.append(f'<span style="color:var(--faint);font-family:var(--mono);font-size:12px">page {page_n}</span>')
        if has_next:
            links.append(f'<a class="back" href="{_page_href(page_n + 1)}">older &rarr;</a>')
        pager = ('<div style="display:flex;gap:16px;justify-content:center;margin-top:16px">'
                 + "".join(links) + "</div>")

    content = '<div class="toolbar"><div></div>' + filter_form + "</div>" + table + pager
    return _layout(
        "sift — audit", "audit", content,
        username=username, is_admin=True,
        page_title="Audit trail",
        subtitle="Every sign-in, verdict, and admin action",
    )


_SCOPE_DIMENSIONS = ("source", "target", "rule")


def render_users(users, current_username, csrf_token="", scopes=None, analyst_stats=None, error=None, notice=None):
    csrf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
    scopes = scopes or {}
    now = dt.datetime.now().isoformat(timespec="seconds")

    rows = []
    for u in users:
        uname = _esc(u["username"])
        is_self = u["username"] == current_username
        active = bool(u.get("is_active", 1))
        locked = bool(u.get("locked_until")) and u["locked_until"] > now
        hidden_user = f'<input type="hidden" name="username" value="{uname}">'
        pills = ""
        if not active:
            pills += ' <span class="pill muted">deactivated</span>'
        elif locked:
            pills += ' <span class="pill v-review">locked</span>'
        if active:
            role_form = (
                f'<form method="post" action="/users/role" style="display:flex;gap:10px;align-items:center">'
                + csrf + hidden_user + _role_select("role", u["role"])
                + '<button class="btn" type="submit">Apply</button></form>'
            )
            reset_form = (
                f'<form method="post" action="/users/password" style="display:flex;gap:10px;align-items:center">'
                + csrf + hidden_user
                + '<input type="password" name="password" placeholder="new password" '
                  'autocomplete="new-password" minlength="8" required class="inline-input">'
                + '<button class="btn" type="submit">Reset</button></form>'
            )
            action_form = "" if is_self else (
                f'<form method="post" action="/users/deactivate" style="display:inline" '
                f'onsubmit="return confirm(\'Deactivate user {uname}? Their sessions end immediately.\')">'
                + csrf + hidden_user
                + '<button class="btn warn" type="submit">Deactivate</button></form>'
            )
        else:
            role_form = f'<span class="mono" style="color:var(--faint)">{_esc(u["role"])}</span>'
            reset_form = ""
            action_form = (
                '<div class="form-row">'
                f'<form method="post" action="/users/reactivate" style="display:inline">'
                + csrf + hidden_user
                + '<button class="btn" type="submit">Reactivate</button></form>'
                f'<form method="post" action="/users/delete" style="display:inline" '
                f'onsubmit="return confirm(\'Permanently delete user {uname}? Audit rows will point at a missing account.\')">'
                + csrf + hidden_user
                + '<button class="btn danger" type="submit">Delete</button></form>'
                "</div>"
            )
        name_style = "" if active else ' style="color:var(--faint)"'
        rows.append(
            f'<tr><td class="mono" data-label="User"><span style="display:inline-flex;align-items:center;gap:8px">'
            f'{_avatar_html(u["username"], 20)}<span{name_style}>{uname}</span></span>'
            + (' <span style="color:var(--faint);font-size:11px">(you)</span>' if is_self else "")
            + pills
            + f'</td><td data-label="Role">{role_form}</td>'
            f'<td class="time" data-label="Created">{_fmt_time(u["created_at"])}</td>'
            f'<td data-label="Password">{reset_form}</td>'
            f'<td data-label="">{action_form}</td></tr>'
        )

    table = (
        '<div class="table-wrap" style="margin-bottom:26px"><table><thead><tr>'
        "<th>User</th><th>Role</th><th>Created</th><th>Password</th><th></th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )

    # Visibility scopes: a user with no rows sees everything; rows are OR'd.
    scope_rows = []
    for u in users:
        for s in scopes.get(u["username"], []):
            scope_rows.append(
                f'<tr><td class="mono" data-label="User">{_esc(s["username"])}</td>'
                f'<td class="mono" data-label="Dimension">{_esc(s["dimension"])}</td>'
                f'<td class="mono" data-label="Pattern">{_esc(s["pattern"])}</td>'
                f'<td data-label="">'
                f'<form method="post" action="/users/scope-delete" style="display:inline">'
                + csrf
                + f'<input type="hidden" name="scope_id" value="{s["id"]}">'
                '<button class="btn" type="submit">Remove</button></form></td></tr>'
            )
    scope_table = (
        ('<div class="table-wrap" style="margin-bottom:14px"><table><thead><tr>'
         "<th>User</th><th>Dimension</th><th>Pattern</th><th></th>"
         "</tr></thead><tbody>" + "".join(scope_rows) + "</tbody></table></div>")
        if scope_rows else
        '<div class="hint" style="margin:0 0 14px">No scopes defined — every user sees every alert.</div>'
    )
    user_opts = "".join(f'<option value="{_esc(u["username"])}">{_esc(u["username"])}</option>' for u in users)
    dim_opts = "".join(f'<option value="{d}">{d}</option>' for d in _SCOPE_DIMENSIONS)
    scope_add = (
        f'<form method="post" action="/users/scope-add" style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">'
        + csrf
        + f'<select name="username" class="inline-input">{user_opts}</select>'
        f'<select name="dimension" class="inline-input">{dim_opts}</select>'
        '<input type="text" name="pattern" placeholder="substring, e.g. ot-" required maxlength="128" class="inline-input">'
        '<button class="btn" type="submit">Add scope</button></form>'
    )
    scope_html = (
        '<p class="panel-label">Visibility scopes &mdash; a user with scope rows sees only matching '
        'alerts (case-insensitive substring, OR across rows); no rows means everything</p>'
        + scope_table + scope_add
    )

    trust_html = ""
    if analyst_stats:
        trows = "".join(
            f'<tr><td class="mono" data-label="Analyst">{_esc(s["username"])}</td>'
            f'<td class="num" data-label="Decisions">{s["decisions"]}</td>'
            f'<td class="num" data-label="Overturned">{s["overturned"]}</td>'
            f'<td class="num" data-label="Weight">{s["weight"]:.2f}</td></tr>'
            for s in analyst_stats
        )
        trust_html = (
            '<p class="panel-label" style="margin-top:26px">Analyst track record &mdash; weight is how much '
            'each verdict moves a rule\'s tally (dampen-only, never above 1.0)</p>'
            '<div class="table-wrap" style="margin-bottom:26px"><table><thead><tr>'
            '<th>Analyst</th><th style="text-align:right">Decisions</th>'
            '<th style="text-align:right">Overturned</th><th style="text-align:right">Weight</th>'
            "</tr></thead><tbody>" + trows + "</tbody></table></div>"
        )

    create = (
        '<p class="panel-label">Add a user</p>'
        '<div class="facts" style="max-width:520px">'
        '<form method="post" action="/users/create">'
        + csrf
        + f'<label style="display:block;margin-bottom:12px;font-size:13px;color:var(--muted)">'
        f'Username<input type="text" name="username" required maxlength="64" '
        f'autocomplete="off" {_INPUT_STYLE}></label>'
        f'<label style="display:block;margin-bottom:12px;font-size:13px;color:var(--muted)">'
        f'Password <span style="color:var(--faint)">(at least 8 characters)</span>'
        f'<input type="password" name="password" required minlength="8" '
        f'autocomplete="new-password" {_INPUT_STYLE}></label>'
        f'<label style="display:block;margin-bottom:16px;font-size:13px;color:var(--muted)">'
        f'Role<div style="margin-top:6px">{_role_select("role", "analyst", style=_INPUT_STYLE.replace("display:block;width:100%;margin-top:6px;", ""))}</div></label>'
        '<button class="btn primary" type="submit">Create user</button>'
        "</form></div>"
    )

    content = (
        _banner(error, notice)
        + '<p class="panel-label">Roles apply immediately; password resets sign that user out everywhere; '
          'retire accounts by deactivating them (audit history keeps its author)</p>'
        + table + trust_html + scope_html + create
    )
    return _layout(
        "sift — users", "users", content,
        username=current_username, is_admin=True,
        page_title="Users",
    )


def render_account(username, role, csrf_token="", error=None, notice=None, email=""):
    csrf = f'<input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">'
    digest_hint = (
        " — used for the digest email, if enabled" if config.DIGEST_ENABLED else ""
    )
    content = (
        _banner(error, notice)
        + '<div class="facts" style="max-width:520px;margin-bottom:26px;display:flex;align-items:center;gap:14px">'
        + _avatar_html(username, 40)
        + '<dl style="margin:0">'
        f"<dt>Username</dt><dd>{_esc(username)}</dd>"
        f"<dt>Role</dt><dd>{_esc(role)}</dd>"
        "</dl></div>"
        '<p class="panel-label">Notifications</p>'
        '<div class="facts" style="max-width:520px;margin-bottom:26px">'
        '<form method="post" action="/account/email">'
        + csrf
        + f'<label style="display:block;margin-bottom:12px;font-size:13px;color:var(--muted)">'
        f'Email{digest_hint}<input type="email" name="email" value="{_esc(email)}" '
        f'placeholder="you@example.org" {_INPUT_STYLE}></label>'
        '<button class="btn primary" type="submit">Save email</button>'
        "</form></div>"
        '<p class="panel-label">Change password</p>'
        '<div class="facts" style="max-width:520px">'
        '<form method="post" action="/account/password">'
        + csrf
        + f'<label style="display:block;margin-bottom:12px;font-size:13px;color:var(--muted)">'
        f'Current password<input type="password" name="current" required '
        f'autocomplete="current-password" {_INPUT_STYLE}></label>'
        f'<label style="display:block;margin-bottom:12px;font-size:13px;color:var(--muted)">'
        f'New password <span style="color:var(--faint)">(at least 8 characters)</span>'
        f'<input type="password" name="new" required minlength="8" '
        f'autocomplete="new-password" {_INPUT_STYLE}></label>'
        f'<label style="display:block;margin-bottom:16px;font-size:13px;color:var(--muted)">'
        f'Confirm new password<input type="password" name="confirm" required minlength="8" '
        f'autocomplete="new-password" {_INPUT_STYLE}></label>'
        '<button class="btn primary" type="submit">Change password</button>'
        '<div class="hint" style="margin:12px 0 0">Changing your password signs you out everywhere.</div>'
        "</form></div>"
    )
    return _layout(
        "sift — account", "account", content,
        username=username, is_admin=(role == "admin"),
        page_title="Your account",
    )


def render_login(error=None, no_users=False):
    if no_users:
        inner = (
            '<p class="panel-label">First-time setup</p>'
            '<p style="font-size:14px;color:var(--muted);margin-bottom:16px">'
            'No users are configured yet. Create the first admin account:</p>'
            '<pre style="background:var(--bg);border:1px solid var(--border);'
            'border-radius:8px;padding:14px;font-family:var(--mono);font-size:13px;'
            'color:var(--text);margin:0">python cli.py init-user</pre>'
        )
        return page("sift — setup", _bare_shell(f'<div class="facts" style="max-width:480px">{inner}</div>'))

    error_html = _banner(error=error) if error else ""
    inner = (
        '<form method="post" action="/login">'
        '<p class="panel-label">Sign in</p>'
        + error_html
        + f'<label style="display:block;margin-bottom:12px;font-size:13px;color:var(--muted)">'
        f'Username<input type="text" name="username" required autocomplete="username" autofocus {_INPUT_STYLE}>'
        f'</label>'
        f'<label style="display:block;margin-bottom:20px;font-size:13px;color:var(--muted)">'
        f'Password<input type="password" name="password" required autocomplete="current-password" {_INPUT_STYLE}>'
        f'</label>'
        '<button class="btn primary" type="submit" style="width:100%;padding:12px;justify-content:center">Sign in</button>'
        '</form>'
    )
    return page("sift — sign in", _bare_shell(inner))
