---
version: 1
slug: "crates-client-ui-ui-pages-settings-slint"
primary_target: "crates/client-ui/ui/pages/settings.slint"
related_targets: ["crates/client-ui/ui/pages/network.slint","crates/client-ui/ui/app.slint"]
---

# Surface Brief: Desktop Settings Page

- **Scope:** `crates/client-ui/ui/pages/settings.slint` (with supporting integration in `crates/client-ui/ui/app.slint`, `crates/client-ui/ui/pages/network.slint`, `crates/client-ui/ui/pages/backup-remote.slint`)
- **Visitor mode:** Operate
- **Audience & job:** Clash of Rust desktop users configuring daily preferences, proxy/DNS/PAC behavior, visual theme, Geo & app updates, scheduled background jobs, and local/remote backups.
- **Constraints:** Inherit Clash of Rust's established Linear-inspired `Theme` system (`palette.slint`), light/dark/seasonal theme packs, `Theme.text-scale` (80%-150%), `800x450` minimum to `950x700` default and wider viewports, Claude protection read-only locks, and existing `settings-section:<index>` geometry keys.

## Direction contract

THESIS: Replace the monolithic 8-section vertical settings scroll and orphaned Network-Tools PAC panel with a clean category-tabbed settings workspace anchored directly on the `设置` header row (no crowded left secondary rail), bringing PAC rules, Geo scheduled updates, and Nutstore WebDAV backup under one roof.

OWN-WORLD: Clash of Rust's Linear-inspired flat neutral surface hierarchy (light `#f5f5f7`/`#efeff2`/`#ffffff`, dark pure-black `#000000`/`#0e0e10` with hairline borders and no dark card shadows; `Theme.canvas`, `Theme.panel-fill`, `Theme.inset`, `Theme.subtle-line`), Azure default accent (`#0066cc`/`#096ee5`, `Theme.accent`, `Theme.accent-wash`, `Theme.primary`) with independent semantic status colors, Lucide 14-16px stroke icons, and constrained `<= 780px` form rows inside hairline-divided `ListPanel` groups.

STORY: Users land on General preferences immediately without a Help banner pushing content down, switch cleanly across 6 focused categories in the `设置` header row (General, Network, Appearance, Updates & Data, Scheduled Tasks, Backup), configure PAC source/auto-update right inside Network, tune Geo scheduled updates with presets or custom minutes in one click, and use a persistent Nutstore-default WebDAV backup URL in Backup.

FIRST VIEWPORT: `设置` header row carries the 6 icon+label category pills inline (dropping cleanly to a top horizontal bar right below the header at narrow/125%+ viewports, never a left sidebar), paired with a top-aligned category header (title + one-line summary) and crisp grouped `ListPanel` rows with live status pills and compact controls.

FORM: Header-inline category tabs with top-bar responsive fallback, selected directly per user confirmation (A1/A2/A3 + header-row submenu preference); seed: none (pinned) "设置里面的二级菜单放到设置那一行作为默认排列方式，并且不需要左边显示二级菜单的方式".

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.
