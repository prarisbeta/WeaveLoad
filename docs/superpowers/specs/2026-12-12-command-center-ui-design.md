# Command Center UI redesign: design

Date: 2026-12-12. Status: draft for review.

## Goal

Restyle the whole Konsol Gateway web interface to match the approved nine-screen mockup: a dark blue "Gateway Command Center" look with a grouped sidebar, a top header, icon stat tiles, pill tabs, status badges, toggles and charts. The dark theme becomes the default. The light theme stays available and keeps working.

Success means: every page renders in the new style in both themes, no page gains horizontal scroll at 1280 px or 375 px, no feature is removed, and no figure appears on screen unless the server computes it.

## What the user said and what is assumed

Said: change the UI/UX to look like the mockup (nine screens: Pusat Keamanan, Log Trafik, Aturan & Riwayat, Tanya AI, MCP & Integrasi, Fleet/Pool/Node, WAF, Insiden, Batas Laju). Dark theme is the default and the light theme remains. The sidebar groups are Pantau, Selidiki, Tindak and Atur. The bell shows the attention count and the Connected badge reflects real status.

Assumed: the mockup is a visual target, not a data contract. Numbers and cards in it that the server cannot compute are left out. The existing information architecture, routes, permissions and i18n keys do not change.

## Global constraints

- Go html/template, no front-end build step, no new JavaScript framework, no web fonts. System font stack only.
- House rule: new markup uses CSS classes only and adds no `style=` attributes. The Content-Security-Policy allows inline styles (`style-src 'self' 'unsafe-inline'`), so a template test enforces the rule instead.
- All colour comes from CSS custom properties defined in `cmd/haproxy-gui/templates/layout.html`. Components never contain a raw hex value.
- Existing template tests keep passing. A page that rendered text before still renders it.
- Charts are server-rendered inline SVG, as the dashboard request chart already is.
- Text contrast is at least 4.5:1 in both themes. Interactive targets are at least 44 px tall on the 375 px layout. Focus rings stay visible. Motion respects `prefers-reduced-motion`.
- Language keys: any new visible string gets an Indonesian and an English key. Chinese and Japanese fall back as they do today.

## Design

### 1. Tokens and themes

The dark palette is a near-black blue background, a card colour one step lighter, a blue accent, and four status colours (red for high, orange for medium, green for active, grey-blue for info). Card radius is 12 px and control radius 8 px. The light theme defines the same variable names with its own values, so no component needs a theme branch.

The initial theme is dark. A theme the user already saved wins over the default. The existing inline theme bootstrap script in `layout.html` keeps its role and only its fallback changes from "follow the system" to "dark".

### 2. Shell

Sidebar: logo block reading "GATEWAY / COMMAND CENTER", small spaced group titles, a line icon on every item, and a soft blue block on the active item. The items and permission checks are the ones in the current four-group navigation.

Header, on every page: a bar at the right with a Connected badge, a bell and an Admin menu. The page title and subtitle stay in each page's own heading, where they are today.

- The Connected badge is green when the HAProxy runtime socket answers and red when it does not. It is computed on the server for each request from the same source the dashboard uses. If no source is configured the badge is hidden rather than shown as connected.
- The bell shows the count from `collectAttention` (pending actions, active alerts, open incidents) and links to Pusat Keamanan. It is hidden for roles that cannot view security data.
- The Admin menu lists the signed-in email and role and a sign-out action. It uses a native `<details>` element, so it works without extra script.
- Below 768 px the sidebar becomes the existing off-canvas drawer.

### 3. Shared components

One set of classes used by every page: stat tile with icon, panel with title, pill tabs, status badge, toggle switch (a styled checkbox), data table with small uppercase headers, and button variants. Existing class names such as `panel`, `badge`, `stat-tile`, `sub-tab` and `table-scroll` are kept and restyled, so pages not listed below pick up the new look without template edits.

### 4. Pages

The nine mockup pages follow the mockup layout. The other pages inherit the shared components.

- Pusat Keamanan: stat tiles, Tren Keamanan area chart, Peringatan Terbaru table. The per-frontend attack panel and the tabs already built stay.
- Log Trafik: stat tiles for total requests, P95 latency and HTTP error rate, Traffic per Jam line chart, recent log table.
- Aturan & Riwayat: kill switch banner, pill tabs, policy toggles, summary card.
- Tanya AI, MCP & Integrasi, Fleet/Pool/Node, WAF, Insiden, Batas Laju: restyled with the shared components.
- Dashboard: keeps its four tiles, the one-hour request chart and the needs-attention panel.

Left out because no data backs them: a "Bot Management" toggle, a "99.9% Tingkat Proteksi" tile, and any health count the fleet does not report. A tile appears only when a handler supplies its number.

## Delivery in three waves

Each wave is a separate release with its own snapshot, so it can be rolled back alone.

1. Tokens, sidebar and header (Connected badge, bell, Admin menu).
2. Shared components.
3. Pages, in three small releases: security (Pusat Keamanan, Insiden, WAF, Aturan & Riwayat), traffic (Log Trafik, Batas Laju, dashboard), then the rest (Tanya AI, MCP & Integrasi, Fleet/Pool/Node).

## Testing

- Template tests: the header contains the Connected badge, the bell and the Admin menu; the first-load theme is dark; no new `style=` attribute appears in templates; every existing page row in `templates_test.go` still passes.
- Unit tests: attention count for the bell, Connected state mapping, chart point generation.
- Visual check each wave at 1280 px and 375 px in both themes: no horizontal overflow, readable contrast, drawer works on mobile.
- Full `bash scripts/gotest.sh` before each release build.

## Risks

- A global token change can make a page that used raw colours unreadable. Mitigation: grep for hex values and `style=` in templates and move them to tokens in wave 1.
- Two themes double the visual checking. Mitigation: check both in every wave rather than at the end.
- Computing the Connected badge on every page adds one runtime call. Mitigation: cache the result for a few seconds, the way the dashboard request chart is cached.

## Out of scope

New features, new routes, changes to permissions or roles, a language switcher change, Chinese and Japanese translations of new strings, and a data model for notifications behind the bell.
