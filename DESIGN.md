---
name: "MyDns Dark Teal"
description: "Shared dark-only operator design system across the MyDns Windows TUI (ratatui) and Android app (framework Views + XML + Lucide icon pack)."
version: "1.2.0"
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
    fontSize: "20sp"
    fontWeight: 600
  hero:
    fontFamily: "Inter"
    fontSize: "18sp"
    fontWeight: 600
  section:
    fontFamily: "Inter"
    fontSize: "16sp"
    fontWeight: 600
  status:
    fontFamily: "Inter"
    fontSize: "11sp"
    fontWeight: 500
  button-primary:
    fontFamily: "Inter"
    fontSize: "15sp"
    fontWeight: 600
    textAllCaps: false
  mono-input:
    fontFamily: "JetBrains Mono"
    fontSize: "14sp"
    fontWeight: 400
  mono-small:
    fontFamily: "JetBrains Mono"
    fontSize: "12sp"
    fontWeight: 400
  body:
    fontFamily: "Inter"
    fontSize: "14sp"
    fontWeight: 400
  muted:
    fontFamily: "Inter"
    fontSize: "13sp"
    fontWeight: 400
  caption:
    fontFamily: "Inter"
    fontSize: "12sp"
    fontWeight: 400
spacing:
  base: "4dp"
  screen-x: "20dp"
  screen-top: "14dp"
  screen-bottom: "20dp"
  panel-padding: "18dp"
  row-padding-x: "14dp"
  row-padding-y: "12dp"
  input-padding: "12dp"
  section-gap: "22dp"
  control-gap: "16dp"
  element-gap: "12dp"
  row-gap: "0dp"
rounded:
  hero: "18dp"
  dialog: "18dp"
  list-container: "16dp"
  panel: "12dp"
  button: "12dp"
  input: "10dp"
  chip: "6dp"
  pill: "999dp"
---

# DESIGN.md

Visual and structural design specification for **MyDns**, unifying the Windows `ratatui` terminal interface and the native Android control app under one shared dark-teal operator identity, custom brand mark, and Lucide vector icon pack.

> For build commands, DNS/TUN invariants, and non-UI architecture rules, see [`AGENTS.md`](AGENTS.md). For underlying engine and protocol specs, see [`docs/superpowers/specs/`](docs/superpowers/specs/).

---

## 1. Visual Theme & Atmosphere

**Precision dark-teal network utility.** MyDns renders as a calm, high-contrast security instrument inspired by Tailscale and Mullvad: obsidian-pine surfaces, restrained tonal layering, crisp phosphor-teal status telemetry when active, and zero wireframe box-in-box clutter.

- **Dark-only by contract**: Neither platform exposes a light theme or theme toggle.
  - **Windows TUI** paints the full terminal frame with `bg` (`#0B0F0E`) on every draw pass (`crates/mydns-windows/src/tui/render.rs`) and frames panels with `BorderType::Rounded`.
  - **Android** anchors `Theme.MyDns` (`android/app/src/main/res/values/themes.xml`) directly to `Theme.Material.NoActionBar` with explicit `android:windowBackground`, `android:statusBarColor`, and `android:navigationBarColor` set to `@color/mydns_bg`, plus `WindowInsets` top/bottom padding.
- **Resting vs. Error Separation**: Disconnected states (`○ OFF`) use calm neutral slate (`#8AA39A`), reserving coral red (`#F26D6D`) strictly for startup failures, unresolved hosts, and failed queries.

---

## 2. Brand Logo & Icon Pack

### Brand Emblem
The **MyDns** brand mark pairs a chamfered protective shield (`#121815` fill, `#32D6A5` border) with an internal 3-node quantum routing triad (`#E8F0EC` outer nodes, `#32D6A5` links and central pulse core):
- **Android In-App Wordmark**: `res/drawable/ic_mydns_logo.xml` (`24dp` VectorDrawable rendered at `30dp` beside `"MyDns"`).
- **Android Adaptive Launcher Icon**: `res/mipmap-anydpi/ic_launcher{,_round}.xml` referencing `ic_launcher_background.xml` (`#0B0F0E` concentric rings) and `ic_launcher_foreground.xml` (emblem centered inside the `66dp` safe zone).
- **Android Notification Status Icon**: `res/drawable/ic_stat_mydns.xml` (`24dp` monochrome silhouette matching the shield + triad).
- **Windows Executable Icon**: `crates/mydns-windows/res/mydns.ico` (7-size RGBA `.ico`: `16, 24, 32, 48, 64, 128, 256` px), compiled natively via `crates/mydns-windows/build.rs` and `rc.exe` with zero Cargo dependencies.

### In-App UI Icon Pack (Lucide v1.88.0, ISC License)
All Android UI icons come from **Lucide** (`24dp` viewport, uniform `1.85dp` stroke, rounded caps/joins), converted to `VectorDrawable` XMLs in `android/app/src/main/res/drawable/` with license attribution at `android/app/src/main/assets/icons/Lucide-ISC-LICENSE.txt`:
- Navigation & Hero: `ic_power`, `ic_shield_check`, `ic_shield_off`, `ic_key_round`, `ic_terminal`, `ic_close`
- Servers & Actions: `ic_server`, `ic_plus`, `ic_trash`, `ic_check`
- Status & Validation: `ic_circle_check`, `ic_alert_triangle`, `ic_circle_x`

Never replace these icons with raw Unicode arrows (`↑`, `↓`), squares (`■`), or plain text `"Remove"` buttons on Android.

---

## 3. Color Palette & Roles

Both platforms bind to the exact same 10 semantic tokens. Every foreground/background pair clears **WCAG AA (>= 4.5:1)**; core text, accent, and warning pairs exceed **9.6:1**.

| Token | Hex | RGB | Android (`colors.xml`) | Windows (`tui::theme`) | Role & Functional Intent |
|---|---|---|---|---|---|
| `bg` | `#0B0F0E` | `11, 15, 14` | `mydns_bg` | `BG` | Root canvas background; system bars; text color on filled `accent` primary buttons (`10.38:1` contrast) |
| `panel` | `#121815` | `18, 24, 21` | `mydns_panel` | `PANEL` | Elevated card/box surface for Hero Card, Upstreams container, Modals, and TUI boxes |
| `panel-border` | `#22312B` | `34, 49, 43` | `mydns_panel_border` | `PANEL_BORDER` | 1px / 1dp hairline border and upstream row dividers |
| `input-bg` | `#0E1512` | `14, 21, 18` | `mydns_input_bg` | `INPUT_BG` | Recessed well surface for `EditText`, metric chips, scheme chips, log well, and TUI `Add DNS` box |
| `text` | `#E8F0EC` | `232, 240, 236` | `mydns_text` | `TEXT` | Primary copy, headings, active `Disconnect` CTA label, terminal icon tint, idle rows (`16.63:1` on `bg`, `15.51:1` on `panel`) |
| `muted` | `#8AA39A` | `138, 163, 154` | `mydns_muted` | `MUTED` | Calm resting `○ OFF` status, section labels, secondary metadata, footer shortcuts (`7.15:1` on `bg`, `6.67:1` on `panel`) |
| `accent` | `#32D6A5` | `50, 214, 165` | `mydns_accent` | `ACCENT` | Primary `Start Protection` fill, `● PROTECTED` / `● LIVE`, `PQC-ONLY` badge, protocol chips, valid preview (`10.38:1` on `bg`) |
| `accent-pressed` | `#27B48B` | `39, 180, 139` | `mydns_accent_pressed` | — | Android primary button pressed state (`7.34:1` against `#0B0F0E` label) |
| `warn` | `#E8B84B` | `232, 184, 75` | `mydns_warn` | `WARN` | Transient `◐ STARTING` / `◐ SYNC`, `Pending restart` pill, `◐ Cooldown` rows, and warning log lines (`10.46:1` on `bg`) |
| `error` | `#F26D6D` | `242, 109, 109` | `mydns_error` | `ERROR` | Strictly for failures: `Start failed` banners, `✗ Unresolved` rows, parse/duplicate errors, and failed log lines (`6.60:1` on `bg`) |

**Critical Contrast Rule**: Filled primary buttons (`#32D6A5` / `#27B48B`) MUST use `bg` (`#0B0F0E`) for button label and icon color—never `#E8F0EC`.

---

## 4. Typography & Copy Rules

- **Android Fonts**: Bundled `Inter` (400/500/600) for UI chrome and `JetBrains Mono` (400) for endpoints, SNI, scheme chips, and logs (`res/font/` + `assets/fonts/`).
- **Windows TUI**: Inherits terminal monospace; `Modifier::BOLD` applies to `"MyDns "`, header state pill, and selected row.
- **Unified Technical English Copy**: Both shells use consistent, jargon-light technical English (`Protection Off`, `Protected`, `Connecting…`, `Start Protection`, `Disconnect`, `Add Upstream`, `Pending restart`, `already configured (duplicate)`). Never repeat `"ML-KEM-768"` identically in adjacent badges (`PQC-ONLY` in top bar + `Hybrid ML-KEM-768 ready` on hero subtitle).

---

## 5. Layout Principles & Spacing

### Android Home & Modals (`MainActivity.kt`)
1. **Top App Bar**: `ic_mydns_logo` (`30dp`) + `"MyDns"` (`20sp` SemiBold) + `PQC-ONLY` pill (`11sp` Medium) + right-aligned `48dp` `ic_terminal` log button (with dismissible unread error dot).
2. **Hero Protection Card** (`18dp` radius, `18dp` padding):
   - Centered `46dp` shield icon circle + `HeroTitle`/`HeroSubtitle` (`1` line, zero orphan wrap, `"Hybrid ML-KEM-768"` when resting) + right `statusPill` (geometric dot + `OFF` / `SYNC` / `LIVE`).
   - Telemetry metric pills (`resolved` / `failed` in `error` red when `> 0`, shown when `RUNNING`).
   - Conditional `errorBanner` (for startup, TUN establish, or profile load failures).
   - Full-width `52dp` `12dp`-radius CTA with `ic_power` and touch ripple (`Start Protection` filled `#32D6A5` when off; sleek dark-bordered `Disconnect` when running).
3. **DNS Server Single-Selector** (single `#121815` `#22312B`-bordered container — zero up/down arrows, zero automatic fallback, zero box-in-box nesting):
   - Section header directly on canvas: `ic_server` + `DNS SERVERS` + count pill + `48dp`-tall `+ Add` pill button (`ic_plus`), plus a separate inline `pendingBanner` row below the header when selection changes while running.
   - **Selected row**: borderless tonal `#162A23` highlight fill (`12dp` radius) + touch ripple, solid `#32D6A5` radio circle with `ic_check`, bright `#E8F0EC` host, concise `"Selected"` / `"<N> ok"` label on right, plus `48dp` `ic_trash` (guarded by confirmation dialog; disabled on sole remaining server).
   - **Unselected rows**: transparent background with `1dp` `#22312B` hairline divider, `2dp` `#789289` hollow radio circle (`>= 3.0:1` WCAG UI contrast), `#C2D1CB` host, `#8AA39A` metadata & `"Not selected"` (`>= 5.8:1` contrast), plus `48dp` `ic_trash`.
   - Tapping any unselected row switches the active selection in `mydns-dns.txt` while keeping all options saved in `mydns-profiles.txt`.
4. **Modal Dialogs** (keeps home screen focused with `0.76` backdrop dim, `16dp` elevation, `<= 440dp` max width, `48dp` flush close button):
   - **Add Upstream Dialog**: Mono scheme chips (`https://`, `tls://`, `quic://`, `h3://`, `6dp` corners, `44dp` min height, active-scheme highlight), auto-focused URI `EditText` (`minHeight 48dp`, crisp unclipped hint), live `nativeParseDns` preview, `Cancel`, and state-gated `Save Upstream` (`12dp` radius, disabled until valid).
   - **Diagnostics Log Dialog**: `ic_terminal` header + `"Copy"` pill, responsive scrollable `JetBrains Mono` stream (`last 60` lines, selectable text, auto-scrolled to bottom, centered empty state).

### Windows TUI 5-Band Layout (`crates/mydns-windows/src/tui/`)
1. **Header (`Length(2)`)**: Line 1 (` ◈ MyDns   PQC-ONLY   <○ OFF | ◐ STARTING | ● PROTECTED | ✗ FAILED>`); Line 2 (`bind · ready/iface` + `✓ ok  ✗ fail  ⚿ <pq_group>` or startup error summary / `[S]` prompt).
2. **Upstreams (`BorderType::Rounded`, height adaptive to terminal)**: Aligned tabular columns with `"—"` SNI placeholder parity and `…` truncation (no column clipping across breakpoints).
3. **Add DNS (`BorderType::Rounded`, conditional `Length(5)`)**: Horizontally scrolled `> <input> ↵` with exact cursor positioning + live `parse_dns_url` preview (`broken-list` guarded).
4. **Log (`BorderType::Rounded`, `Min(3)`)**: 200-line ring buffer, `PgUp`/`PgDn`/`End` scrolling, severity coloring (`error` / `warn` / `accent`).
5. **Footer (`Length(1)`)**: Width-adaptive context-sensitive key legend.

---

## 6. Responsive Breakpoints & Guardrails

- **TUI Column Breakpoints (`format_upstream_row`)**: `< 60` cols hides `sni`/`rate`/`pq`; `60..=71` shows `sni` when `sni != host`; `72..=95` adds `RATE`; `>= 96` adds `PQC`.
- **Android**: `stateHidden|adjustResize` + `WindowInsets` padding ensures zero keyboard popup on launch and zero bottom clipping.
- **Do's & Don'ts**:
  - **Do** keep `crates/mydns-windows/res/mydns.ico`, `ic_mydns_logo.xml`, `ic_launcher_*`, and `ic_stat_mydns.xml` visually synchronized on the shield + 3-node triad identity.
  - **Do** use Lucide `VectorDrawable` assets (`res/drawable/ic_*.xml`) for all Android icons; keep `assets/icons/Lucide-ISC-LICENSE.txt` updated.
  - **Don't** nest bordered cards inside bordered containers or display a permanent raw `EditText` form on the Android home screen.
  - **Don't** add redundant footer helper prose or backend jargon (e.g., `"tap to select"`, `"no fallback"`) beneath native radio controls.
  - **Don't** use `#F26D6D` red for the normal resting `OFF` state.
  - **Don't** introduce AndroidX, Material3, or Jetpack Compose into `android/`.

---

## 7. Implementation & Asset File Mapping

| Layer | Windows Source | Android Source |
|---|---|---|
| Brand Logo & App Icon | `crates/mydns-windows/res/{mydns.ico,mydns.rc}` + `build.rs` | `res/drawable/{ic_mydns_logo,ic_launcher_foreground,ic_launcher_background,ic_stat_mydns}.xml` + `res/mipmap-anydpi/` |
| Lucide Icon Pack | Unicode geometric tokens (`◈`, `⚿`, `✓`, `✗`) | `res/drawable/ic_{power,shield_check,shield_off,key_round,plus,trash,check,terminal,server,circle_check,alert_triangle,circle_x,close}.xml` |
| Color & Theme Tokens | `crates/mydns-windows/src/tui/theme.rs` | `res/values/{colors,themes}.xml` |
| Layout & Modals | `crates/mydns-windows/src/tui/{mod,render,rows,input}.rs` | `java/com/mydns/{MainActivity,AddUpstreamDialog,RemoveUpstreamDialog,LogsDialog,UiHelpers}.kt` + `AndroidManifest.xml` |
| Service, Core & JNI | `crates/mydns-core/src/{pool,upstream/mod}.rs` | `java/com/mydns/MyDnsService.kt` + `crates/mydns-android/src/lib.rs` |
