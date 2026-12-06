Plan identity: docs/superpowers/plans/2026-12-06-mydns-ui-redesign-plan.md
Spec: docs/superpowers/specs/2026-12-06-mydns-ui-redesign-design.md (commit 1d5426f)
Base commit used for this run: 1d5426f
Note: crates/mydns-windows/src/main.rs has UNCOMMITTED elevation (runas) diff pre-existing in worktree — left untouched, not part of plan.

## Task 1: Parser DNS bebas (core) — DONE
- Test file: crates/mydns-core/tests/dns_url_check.rs (5 tests: spec_examples, rejected, precedence_and_labels, canonical_roundtrip, same_upstream_identity)
- RED: unresolved imports dns_url_for/parse_dns_url/same_upstream (compile error) — confirmed.
- GREEN: cargo test -p mydns-core --test dns_url_check 5/5 PASS; cargo test -p mydns-core full suite ok (13 ok lines). Commit 74bbfa5.
- Ruling: ParseOutcome needed manual Debug impl because tests use unwrap_err (UpstreamCfg has no Debug) — added small Debug impl using dns_url_for.
- Ruling: spec example `doh.tiar.app:8443/custom` initially failed (port 8443 not canonical + port-wins rule). Interpreted: canonical ports decide; non-canonical port + path -> DoH with explicit port (only DoH/DoH3 carry paths). Bare host:53 without path still rejected (test added).
Minor (deferred): none.

## Task 3: Baris tabel murni — DONE
- UpstreamRow/upstream_rows/format_upstream_row in crates/mydns-windows/src/tui.rs; tests rows_join_by_index_not_label, rows_stopped_and_extra, row_format_columns_shrink. GREEN 5/5 tui tests.
- Incident: first patch attempt used python3 (not on PATH) then an edit whose anchors did not match — both no-ops, caught because test count stayed 2. Re-applied with exact anchors; diff +150 lines verified before commit.
Minor (deferred): none.

## Task 4 (TUI rework) + Task 5 (main.rs integration) — DONE (commits 59a8168, c40a9b3)
- T4: giant-edit attempt failed silently (file intact, verified by grep/build); redone in small verified steps: imports → Cmd/UiState/InputMode → header_line/preview_line/log_line_style → draw() → run(). Lesson: verify every edit with grep/build immediately.
- T5: effective_rows() preload, Cmd::Add/Remove arms (dup check via same_upstream, persist whole effective list via write_dns_list, pending_restart while running), starting flag set/clear around start_sequence, stamped() HH:MM:SS prefix on sink lines only, start_sequence applies mydns-dns.txt when non-empty (bad line fails Start loud).
- Core addition: clone_upstream() snapshot helper in upstream/mod.rs (parse of canonical URL) since UpstreamCfg has no Clone.
- NOTE Ruling: main.rs commit c40a9b3 sweeps in the pre-existing uncommitted elevate_if_needed/is_elevated UAC diff (predates session, noted since ledger creation). Kept as-is; commit message discloses it.
- Trading: Task 4 and 5 committed separately but tested together: cargo test --workspace = 20 suites ok, 0 failures.

## Task 6 — DONE
- README: Quick start keys + free-form examples; Config section documents mydns-dns.txt.
- cargo fmt reformatted 12 out-of-scope files → reverted via git checkout (only redesign files + README kept formatted).
- Final verify at c40a9b3+fmt+README: cargo test --workspace = 20 suites ok 0 failed; clippy --workspace -D warnings clean.
- NOT verified: live TUI eyeball (needs interactive console + admin); Android UI (phase 2, parser locked for reuse).

## Whole-branch review (del_mxbsnpr0_5yx4) — Critical/Important fixed, Minor fixed
- Critical: persist-failure rollback (Add pop / Remove re-insert + pending restore); clone_upstream field-copy (no expect panic under UI mutex).
- Important: start_sequence returns started_rows → UI resyncs rows to pool actually started; rows_broken flag refuses persist after failed initial load; non-numeric/empty port = parse error; bracketed non-IP rejected; colon-host rejected; TUI locks poison-tolerant (unwrap_or_else into_inner, 7 sites).
- Minor: cursor x+3 + clamp; selected reclamp in draw; preview omits path for Dot/Doq; dns_url_for/same_upstream SNI case-insensitive + DoT/DoQ path-insensitive dedupe; load_dns_list cuts comments only at " #" (fragment lines fail loud).
- Regression tests: reviewer_regressions + file_fragment_rejected_loud (dns_url_check now 7 tests).
- Deferred (minor, accepted): wide-char cursor width; write_dns_list rename-over-existing on Windows still unverified empirically; live TUI eyeball needs user console+admin.
- Final: clippy -D warnings clean; workspace 20 suites ok.
