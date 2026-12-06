---
name: "MyDns Dark Teal"
description: "Shared dark-only operator design system across the MyDns Windows TUI (ratatui) and Android app (framework Views + XML)."
version: "1.0.0"
theme: "dark-only"
colors:
  bg: "#0B0F0E"
  panel: "#121815"
  panel-border: "#22312B"
  input-bg: "#0E1512"
  text: "#E8F0EC"
  muted: "#8AA39A"
  accent: "#32D6A5"
  accent-pressed: "#27B48B"
  warn: "#E8B84B"
  error: "#F26D6D"
typography:
  ui-sans: "Inter"
  mono: "JetBrains Mono"
  title:
    fontFamily: "Inter"
    fontSize: "28sp"
    fontWeight: 600
  status:
    fontFamily: "Inter"
    fontSize: "16sp"
    fontWeight: 500
  button-primary:
    fontFamily: "Inter"
    fontSize: "15sp"
    fontWeight: 600
    textAllCaps: false
  mono-input:
    fontFamily: "JetBrains Mono"
    fontSize: "15sp"
    fontWeight: 400
  body:
    fontFamily: "Inter"
    fontSize: "14sp"
    fontWeight: 400
  muted:
    fontFamily: "Inter"
    fontSize: "14sp"
    fontWeight: 400
spacing:
  base: "4dp"
  screen-x: "24dp"
  screen-top: "40dp"
  screen-bottom: "24dp"
  panel-padding: "16dp"
  input-padding-x: "12dp"
  input-padding-y: "10dp"
  section-gap: "24dp"
  control-gap: "20dp"
  element-gap: "12dp"
  tight-gap: "8dp"
rounded:
  panel: "12dp"
  input: "10dp"
  button: "10dp"
---

# DESIGN.md

Visual and structural design specification for **MyDns**, unifying the Windows `ratatui` terminal interface and the native Android control screen under one shared dark-teal operator identity.

> For build commands, DNS/TUN invariants, and non-UI architecture rules, see [`AGENTS.md`](AGENTS.md). For underlying engine and protocol specs, see [`docs/superpowers/specs/`](docs/superpowers/specs/).

---

## 1. Visual Theme & Atmosphere

**Precision dark-teal network utility.** MyDns renders as a quiet, high-contrast diagnostic instrument rather than a consumer VPN app: deep obsidian-pine surfaces, hairline borders, crisp phosphor-teal status telemetry, and zero decorative clutter.

- **Dark-only by contract**: Neither platform exposes a light theme or theme toggle.
  - **Windows TUI** paints the full terminal frame with `bg` (`#0B0F0E`) on every draw pass (`crates/mydns-windows/src/tui.rs`) so users running light-mode PowerShell/Windows Terminal still see the intended dark surface.
  - **Android** anchors `Theme.MyDns` (`android/app/src/main/res/values/themes.xml`) directly to `Theme.Material.NoActionBar` with explicit `android:windowBackground` (`@color/mydns_bg`), preventing DayNight auto-inversion.
- **Density & Restraint**: Every surface serves operational control or live inspection (status, upstream list, live parse preview, log tail). Zero decorative illustrations, zero gradient meshes, zero animations beyond immediate state swaps.

---

## 2. Color Palette & Roles

Both platforms bind to the exact same 10 semantic tokens. Every foreground/background pair clears **WCAG AA (>= 4.5:1)**; core text, accent, and warning pairs exceed **9.6:1**.

| Token | Hex | RGB | Android (`colors.xml`) | Windows (`tui::theme`) | Role & Functional Intent |
|---|---|---|---|---|---|
| `bg` | `#0B0F0E` | `11, 15, 14` | `mydns_bg` | `BG` | Root canvas background; text color on filled `accent` primary buttons (`10.38:1` contrast) |
| `panel` | `#121815` | `18, 24, 21` | `mydns_panel` | `PANEL` | Elevated card/box surface for Upstreams, Log, and Android upstream editor card |
| `panel-border` | `#22312B` | `34, 49, 43` | `mydns_panel_border` | `PANEL_BORDER` | 1px / 1dp hairline border separating surfaces; default secondary button stroke |
| `input-bg` | `#0E1512` | `14, 21, 18` | `mydns_input_bg` | `INPUT_BG` | Recessed field surface for `Add DNS` box (TUI), `EditText` (Android), and secondary button pressed fill |
| `text` | `#E8F0EC` | `232, 240, 236` | `mydns_text` | `TEXT` | Primary readable copy, headings, idle upstream rows, normal log lines (`16.63:1` on `bg`, `15.51:1` on `panel`) |
| `muted` | `#8AA39A` | `138, 163, 154` | `mydns_muted` | `MUTED` | Secondary metadata (`bind`, `iface`), input hints, footer shortcuts, captions (`7.15:1` on `bg`, `6.67:1` on `panel`) |
| `accent` | `#32D6A5` | `50, 214, 165` | `mydns_accent` | `ACCENT` | Primary CTA fill (Android), `● RUNNING` status, selected TUI row, active `Add DNS` border/`>`, valid `✓` preview, live `↑ ok ↓ fail` counters (`10.38:1` on `bg`) |
| `accent-pressed` | `#27B48B` | `39, 180, 139` | `mydns_accent_pressed` | — | Android primary button pressed state (`7.34:1` against `#0B0F0E` label) |
| `warn` | `#E8B84B` | `232, 184, 75` | `mydns_warn` | `WARN` | Transient `◐ STARTING` status and `◐` circuit-breaker cooldown upstream rows (`10.46:1` on `bg`, `9.76:1` on `panel`) |
| `error` | `#F26D6D` | `242, 109, 109` | `mydns_error` | `ERROR` | `■ STOPPED` status, `✗` unresolved rows, parse/duplicate `✗` errors, and failed log lines (`6.60:1` on `bg`, `6.15:1` on `panel`) |

**Critical Contrast Rule**: Filled primary buttons (`#32D6A5` / `#27B48B`) MUST use `bg` (`#0B0F0E`) for button label text—never `#E8F0EC` (light text on `#32D6A5` fails contrast at ~1.6:1).

---

## 3. Typography Rules

### Font Pairing (Android)
Fonts are bundled locally in `android/app/src/main/res/font/` with licenses under `android/app/src/main/assets/fonts/`:
- **UI Sans (`Inter`)**: Used for titles, status badges, labels, buttons, and operational notes.
- **Technical Mono (`JetBrains Mono`)**: Reserved for DNS hosts, ports, URLs, and multi-line upstream input so `1`/`l`/`I`, `0`/`O`, and `:port`/`?sni=` stay unambiguous.

| Role | Style Resource (`themes.xml`) | Family | Weight | Size | Color | Usage |
|---|---|---|---|---|---|---|
| Screen Title | `TextAppearance.MyDns.Title` | Inter | 600 (SemiBold) | `28sp` | `text` | App header (`MyDns`) |
| Status | `TextAppearance.MyDns.Status` | Inter | 500 (Medium) | `16sp` | dynamic (`accent` / `error`) | `● RUNNING`, `■ STOPPED` |
| Button | `TextAppearance.MyDns.ButtonPrimary` | Inter | 600 (SemiBold) | `15sp` | `bg` (primary) / `accent` (secondary) | `Mulai`, `Berhenti`, `Simpan daftar` (`isAllCaps = false`) |
| Mono Input | `TextAppearance.MyDns.Mono` | JetBrains Mono | 400 (Regular) | `15sp` | `text` (hint `muted`) | Upstream URL/host editor (`EditText`) |
| Body | `TextAppearance.MyDns.Body` | Inter | 400 (Regular) | `14sp` | `text` | Standard readable content |
| Muted | `TextAppearance.MyDns.Muted` | Inter | 400 (Regular) | `14sp` | `muted` | Field guidance and footer notes |

### Terminal Typography (Windows TUI)
The TUI inherits the user's monospace console font and grid. Visual hierarchy relies on color differentiation (`text` vs. `muted` vs. semantic accents) and restrains `Modifier::BOLD` strictly to two header tokens:
1. The application name `" MyDns "` (`text`, bold).
2. The active state badge (`◐ STARTING`, `● RUNNING`, `■ STOPPED`, bold).

### Bilingual Operator Copy Convention
MyDns intentionally mixes crisp English protocol/telemetry tokens with concise Indonesian user prompts:
- **Always English/Technical**: `MyDns`, `● RUNNING`, `■ STOPPED`, `◐ STARTING`, `DOH`, `DOT`, `DOQ`, `DOH3`, `SNI`, `ok=`, `fail=`, `iface`.
- **Indonesian Action & Guidance Copy**: `Mulai`, `Berhenti`, `Simpan daftar`, `ketik alamat DNS — contoh: ...`, `sudah ada (duplicate)`, `tersimpan — berlaku saat Start berikutnya`, `daftar berubah — berlaku saat restart`.
- Keep button labels sentence-case (`isAllCaps = false`); never force ALL-CAPS on action buttons.

---

## 4. Layout Principles & Spacing

### Android Single-Screen Layout (`MainActivity.kt`)
Single-column vertical `LinearLayout` centered horizontally on `bg` (`#0B0F0E`), using `dp` multiples of `4dp`:
- **Screen padding**: `24dp` left/right/bottom, `40dp` top.
- **Vertical hierarchy (top to bottom)**:
  1. `MyDns` title (`Gravity.CENTER`)
  2. Status line (`paddingTop: 8dp`, `paddingBottom: 20dp`)
  3. Full-width primary toggle CTA (`minHeight: 52dp`)
  4. `24dp` gap -> Upstreams card panel (`bg_panel`, `padding: 16dp`):
     - Muted instruction label (`paddingBottom: 8dp`)
     - Multiline monospace `EditText` (`minLines = 4`, `padding: 12dp` H / `10dp` V)
     - `12dp` gap -> Full-width secondary save button (`minHeight: 48dp`)
  5. `16dp` top gap -> Persistent restart-semantics note (`muted`)
- Every interactive control satisfies `>= 48dp` touch target height.

### Windows TUI 5-Band Layout (`tui.rs`)
Fullscreen alternate-screen vertical stack (`Layout::Vertical`) computed live from `f.area()` every 250ms tick / key event:
1. **Header (`Length(1)`)**: ` MyDns  <STATE>  <bind>  iface <idx>   [↑ <ok>  ↓ <fail>]`
2. **Upstreams Panel (`Length((rows + 2).min(12))`)**: Bordered box (`Upstreams`, or `Upstreams — berlaku saat restart` when `pending_restart`), caps at 12 rows including borders so Log always retains vertical space.
3. **Add DNS Panel (`Length(5)`, conditional on `[A]`)**: Bordered box (`Add DNS`, `accent` border), line 1 prompt `> <input> ↵` with hardware cursor positioned on line 1, line 2 live parser preview (`parse_dns_url`).
4. **Log Panel (`Min(3)`)**: Bordered box (`Log`), tail-pinned 200-entry ring buffer, wrapped without trimming (`Wrap { trim: false }`).
5. **Footer (`Length(1)`)**: Context-sensitive key legend in `muted`.

---

## 5. Depth, Elevation & Borders

MyDns uses **tonal layering + 1px/1dp hairline borders** instead of shadows, blurs, or glassmorphism:

- **Elevation Ladder (darkest to lightest)**:
  - Level 0 (Canvas): `bg` (`#0B0F0E`)
  - Level 1 (Recessed Well / Input): `input-bg` (`#0E1512`)
  - Level 2 (Card / Panel): `panel` (`#121815`)
- **Borders & Radii**:
  - **Android containers**: `bg_panel.xml` uses `12dp` corner radius + `1dp` `#22312B` stroke; `bg_input.xml`, `bg_primary_button.xml`, and `bg_secondary_button.xml` share `10dp` corner radius (`1dp` `#22312B` stroke on input & resting secondary button, shifting to `1dp` `#32D6A5` when secondary button is pressed).
  - **Windows TUI**: Single-line box borders (`Borders::ALL`) in `panel-border` (`#22312B`) on `panel` (`#121815`); active `Add DNS` switches border color to `accent` (`#32D6A5`) on `input-bg` (`#0E1512`).
- **No Drop Shadows**: Android framework `Button` state list animators/shadows must stay visually subordinate to the flat `bg_primary_button` / `bg_secondary_button` drawables; never add Material card elevation shadows or blurred backdrop panels.

---

## 6. Component Stylings

### Status Semantics (Never Color Alone)
Every operational state combines an explicit ASCII/Unicode glyph, text state, and semantic color:

| State / Context | Glyph + Label | Token | Platform |
|---|---|---|---|
| Active / Forwarding | `● RUNNING` | `accent` (`#32D6A5`) | Windows TUI + Android |
| Start Sequence In-Flight | `◐ STARTING` | `warn` (`#E8B84B`) | Windows TUI |
| Inactive / Halted | `■ STOPPED` | `error` (`#F26D6D`) | Windows TUI + Android |
| Healthy Upstream Row | `●` | `panel` / `accent` (selected) | Windows TUI |
| Cooldown (Circuit Open) | `◐` | `warn` (`#E8B84B`) | Windows TUI |
| Bootstrap Unresolved | `✗` | `error` (`#F26D6D`) | Windows TUI |
| Idle / Pending Restart Row | `—` | `text` / `muted` | Windows TUI |

### Buttons (Android)
- **Primary Toggle (`Mulai` / `Berhenti`)**: Solid `#32D6A5` (`#27B48B` pressed), `10dp` radius, `minHeight = 52dp`, `15sp` Inter SemiBold in `#0B0F0E`, no uppercase transform.
- **Secondary Action (`Simpan daftar`)**: Transparent fill (`#0E1512` pressed), `1dp` `#22312B` border (`#32D6A5` pressed), `10dp` radius, `minHeight = 48dp`, `15sp` Inter SemiBold in `#32D6A5`.

### Upstreams Table & Add DNS (Windows TUI)
- **Row Anatomy**: `<marker> <idx> <PROTO> <host> <port> [sni] ok=<n> fail=<n> [pct%] <state>`
  - Selected row prefixes `>` and highlights the entire row in `accent` (`#32D6A5`) over `panel`.
  - Unselected rows tint by severity (`✗` -> `error`, `◐` -> `warn`, otherwise `text`).
  - Counters join onto rows strictly **by pool index** (never by `EntryStats.label`), and freeze to `0` / `—` whenever `pending_restart` is true.
- **Add DNS Live Preview**:
  - Empty input: muted hint showing valid free-form formats (`quic://doh.tiar.app · doh.tiar.app · tls://8.8.8.8?sni=dns.google`).
  - Valid parse (`parse_dns_url`): `✓ <PROTO> · <PORT> · [<PATH> · ]SNI <sni>` (plus `⚠ <warning>` if present, plus `tersimpan — berlaku saat Start berikutnya` when running) in `accent`. Omit `<PATH>` for `DoT`/`DoQ` so canonical normalization stays truthful.
  - Duplicate (`same_upstream`): `✗ sudah ada (duplicate)` in `error`.
  - Parse failure: `✗ <error>` in `error`.

### Log Panel (Windows TUI)
- Renders the tail fitting `inner_h` from a 200-line `VecDeque<String>`.
- Lines containing `failed`, `restore failed`, or `error` (case-insensitive) render in `error` (`#F26D6D`); all other lines render in `text` (`#E8F0EC`).

---

## 7. Responsive Behavior

- **Windows TUI Width Breakpoints (`format_upstream_row` in `tui.rs`)**:
  - `< 60` columns: Drops both `sni` and success-rate percentage; retains marker, index, protocol, host, port, `ok`, `fail`, and state glyph.
  - `60..=71` columns: Adds `sni` (`:<24`) **only when `sni != host`** (omits redundant SNI).
  - `>= 72` columns: Adds `{pct:>3}%` success rate when `attempts > 0`.
  - Terminal resize requires zero cached layout state (`draw()` computes directly from `f.area()` each frame) and never splits tokens mid-word.
- **Android Viewport Scaling**:
  - Top-level `LinearLayout` uses `MATCH_PARENT` widths on the primary CTA and upstream card, letting content reflow cleanly across phone screen widths while preserving `24dp` horizontal margins and `>= 48dp` interactive targets.

---

## 8. Do's and Don'ts

- **Do** share the exact 10 hex tokens across `crates/mydns-windows/src/tui.rs` and `android/app/src/main/res/values/colors.xml` whenever adding or adjusting UI states.
- **Do** pair every status color with an explicit symbol (`●`, `◐`, `■`, `✓`, `✗`, `⚠`, `—`) so status remains legible on monochrome or color-deficient displays.
- **Do** paint the explicit `#0B0F0E` background on every root surface (`Block::default().style(theme::base())` in TUI; `windowBackground` on Android).
- **Do** use `bg` (`#0B0F0E`) text on `#32D6A5` filled primary buttons.
- **Don't** add a light mode, gradient backgrounds, card drop shadows, or glassmorphic blur effects.
- **Don't** introduce Jetpack Compose, AndroidX, Material3, or AppCompat into `android/`—framework widgets + XML drawables are an intentional binary-size boundary.
- **Don't** display `path` in TUI previews for `DoT` or `DoQ`, and don't show `sni` in table rows when `sni == host`.
- **Don't** join `EntryStats` to TUI rows by string label or display live counters on modified rows while `pending_restart` is true.
- **Don't** uppercase action button copy (`isAllCaps = false`).

---

## 9. Agent Implementation & File Mapping

When updating visual tokens or UI components, keep these authoritative files synchronized:

| Design Layer | Windows TUI Source | Android Source |
|---|---|---|
| Color tokens | `crates/mydns-windows/src/tui.rs` (`mod theme`) | `android/app/src/main/res/values/colors.xml` |
| Theme & type scale | `crates/mydns-windows/src/tui.rs` (`header_line`, `draw`) | `android/app/src/main/res/values/themes.xml` |
| Bundled font files | Host terminal monospace | `android/app/src/main/res/font/{inter_*,jetbrains_mono_regular}.{xml,ttf}` |
| Containers & button states | `ratatui::widgets::Block` (`tui.rs`) | `android/app/src/main/res/drawable/bg_{panel,input,primary_button,secondary_button}.xml` |
| Screen layout & interaction | `crates/mydns-windows/src/tui.rs` (`draw`, `run`) | `android/app/src/main/java/com/mydns/MainActivity.kt` |
| Live preview & canonical URLs | `crates/mydns-core/src/upstream/mod.rs` (`parse_dns_url`, `dns_url_for`, `same_upstream`) | `android/app/src/main/java/com/mydns/MainActivity.kt` + `crates/mydns-android/src/lib.rs` |
