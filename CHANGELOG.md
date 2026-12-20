# Changelog

All notable changes to `actenon-scan` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Deprecation policy

- **Public API** = anything in `actenon_scan.api` (re-exported in
  `actenon_scan.__init__`). Includes `scan_path`, `scan_path_parallel`,
  `Finding`, `ScanResult`, `Ruleset`, `SinkRule`, `load_rules`,
  `load_default_rules`, `FileCache`, `get_default_cache_dir`.
- **CLI surface** = subcommand names, positional args, `--flags` documented
  in `actenon-scan --help` and README.
- **Output schemas** = JSON output structure, SARIF rule/result field names,
  Finding dataclass field names.
- **Breaking changes** to any of the above require a major version bump
  (e.g. v1.x → v2.0) and a 2-release deprecation cycle: the old API
  stays working with a `DeprecationWarning` for one minor release, then
  is removed in the next minor release, then the major version bumps.
- **Bug fixes** that change finding output (e.g. fixing a false positive
  that was previously reported) are NOT breaking changes — they are
  noted in the release notes but don't require a deprecation cycle.
- **New rules** added to `default_rules.json` may produce new findings on
  existing repos; this is NOT a breaking change (the ruleset version in
  `default_rules.json` is bumped instead).

## [1.6.0] — unreleased (release candidate)

### Added
- `normalise_path` is exported from `actenon_scan.authority` so runtime enforcement can spell filesystem
  resources the same way the extractor does. The private `_normalise_path` name remains.
- `tiktoken.get_encoding` and `tiktoken.encoding_for_model` are named as `http.get` of
  `https://openaipublic.blob.core.windows.net/encodings/<encoding>.tiktoken`. A literal encoding or a
  known model prefix resolves; any other encoding or model stays `UNRESOLVED`. This is static naming,
  not an OS jail, and it does not change finding-scanner output, labelled-sample recall, or corpus triage.
- `actenon_scan.authority`: structured authority evidence for Python projects. Every consequential call
  (HTTP requests, OpenAI/Anthropic/LangChain model calls, PyGithub operations, file writes and deletes,
  process execution, SMTP) becomes an `AuthorityEvidence` record with `action`, `resource`,
  `resource_state` (RESOLVED / TEMPLATE / UNRESOLVED), unresolved parts, provenance of every input
  (literal, constant, `.env`/environment value, parameter), source location, the complete call, the API
  that performs it, and whether the enclosing function is an agent tool. Resources are resolved through
  constants, `self.` attributes, f-strings and helper-function call sites; dynamic parts stay unresolved
  and secret-looking configuration values are never inlined. `routes.classify_http` is the
  request-to-authority vocabulary shared with runtime enforcement (Airlock); GitHub REST routes map to
  `github.*` actions on `github.com/<owner>/<repo>`.
- `actenon-scan authority PATH [--format json|text]`.
- Optional Airlock handoff in the default report and in `explain`. When the most-exposed finding is a
  Python `github.contents.write` (e.g. PyGithub `create_file`), the report names the write's target
  (`Target:`) and adds a second, optional remediation after Scan's own repository-native guard: what
  Actenon Airlock would do at runtime. A fixed repository gets review, approve and run commands. A
  repository the model chooses is reported as one Airlock keeps blocked, with no approve step. Derived
  from `actenon_scan.authority`; no other action, language or output format gets a suggestion. Scan does
  not import, install or approve anything in Airlock. See `docs/AIRLOCK.md`.
- The report's `Next:` commands are printed as `uvx actenon-scan ...` when Scan itself was run by `uvx`.
  The plain `actenon-scan ...` did not exist on the user's PATH after `uvx actenon-scan scan .`.
- When more than half of the analysis errors are `SyntaxError`s in Python files and the scanned project's
  `pyproject.toml` `requires-python` lower bound is newer than the Python Scan runs on, the default report
  adds one line under the failed files naming both versions and how to rerun (`Rerun with: uvx --python
  3.14 actenon-scan scan .` under uvx). This covers the findings report, the clean report, and the
  all-guarded summary, where it follows the `ANALYSIS INCOMPLETE` lines. The suggested version must
  satisfy every clause of `requires-python` (`!=`, `!=X.*`, `<`, `<=` as well as the lower bounds; `X.Y`
  only if every `X.Y.z` does); otherwise, or for any clause Scan cannot evaluate, there is no line.
  Every error is still listed; JSON, SARIF and `--format list` are unchanged. `requires-python` is read
  with `tomllib`/`tomli`, or on Python 3.10 without either from a single-line value under `[project]`
  (any other table header, or a multi-line string before the value, means no line), so Scan keeps zero
  runtime dependencies.
- TypeScript/JavaScript: raw tool-schema dispatch (r07), already recognised in Python. A sink in the
  branch that a schema-declared tool name selects (`if (name === "save_skill")`, `case "delete_file":`) is
  agent-reachable, so hand-written MCP servers without an SDK import are no longer silent. Stricter than
  the Python signal: `else` branches, negated conditions and `parameters: [...]` lists never count. No
  finding changes on the ten TS-bearing corpus repositories.

### Fixed
- The content-hash cache key did not include the Python version. After a scan on Python 3.12, a rerun on
  3.14 replayed the cached 3.12 `SyntaxError`s for files 3.14 parses. The key now includes the
  interpreter's major.minor; existing cache entries miss once.
- The default report crashed with `NameError: _format_unsupported` when every capability had a
  recognised guard and the repository also contained a file in an unsupported language.
- `Model-controlled inputs:` listed keyword arguments that pass a constant, e.g. `branch` in
  `create_file(path, message, content, branch="main")`. Constant keyword values are no longer listed,
  and the most-exposed ranking uses the same rule. Aliases are not followed: `create_file(..., branch=b)`
  still lists `branch` even if `b` is a constant.
- TypeScript/JavaScript: `import { writeFileSync } from "node:fs"` and the other import forms of `fs`,
  `node:fs`, `fs/promises` and `node:fs/promises` matched no FILE-WRITE or DATA-DELETE-FILE rule, even
  inside a recognised tool handler. Calls are now resolved through the import binding (never through the
  name alone), in both the per-file detector and the cross-file sink discovery.
- TypeScript/JavaScript: the `tool(` and `execute:` reachability signals matched MCP client calls
  (`client.tool("name", args)`), lookups (`registry.tool(id)`) and config keys
  (`authority: { execute: programs }`), marking harness and demo code as tool handlers. They now require
  registration syntax. One existing false positive (a demo's constant `execSync`) is gone; no registration
  shape covered by the tests is lost.
- `classify_http` ended the host at `/`, so `https://host?query` was named `host?query` while the same
  request with a `/` path was named `host`. The authority now ends at the first `/`, `?` or `#` (RFC 3986).
- `corpus-triage.json` records `scanner_version_measured_with` 1.6.0 so the claims staleness check matches
  this unreleased package. The hand-triaged entries, totals, and 2026-09-21 measurement are unchanged.
- `requests.request(...)`, `httpx.request(...)` and `session.request(...)` were invisible to the
  `NET-EGRESS` rule.
- `call_text` was truncated to 120 characters (80 for some chains in the Python, TypeScript and Go
  detectors), cutting long URLs mid-way. It now holds the complete call; snippet hashes (baselines) are
  computed from the source line and are unchanged.
- Reports no longer imply complete analysis when supported files failed to parse. The all-guarded summary
  printed only "N files scanned"; the Markdown (PR comment) and HTML reports said "Supported source files
  were parsed and analysed" and, on clean scans, omitted unsupported-language files; SARIF reported
  neither. Every human-readable format now opens with `ANALYSIS INCOMPLETE: N supported file(s) could not
  be parsed and were NOT analysed` and lists the files; the "verified" sentence is qualified; SARIF adds an
  `error` tool notification per failed file (with its location), a `warning` per unsupported language and
  `analysis_error_count` / `unsupported_file_count` driver properties. The GitHub Action emits workflow
  warnings for both from `results.json` (its old console grep never matched) and adds the statement to the
  PR comment. Findings, `files_scanned`, JSON fields and exit codes are unchanged.
- Evidence gates fail closed (independent audit). `check_corpus_triage.py` turned a scanner exception into
  "0 findings", passed when a triaged TRUE_POSITIVE stopped being found, ignored pinned repositories with no
  result and files that failed to analyse, compared short repository names to `owner/name` keys (so the
  control-repository check never ran on committed results, and re-measured findings all looked untriaged),
  and accepted one finding triaged twice. Each is now a failure; re-measured repositories record
  `analysis_errors`, and only an explicit `accepted_analysis_errors` in `pinned_repos.json` allows any.
  `check_benchmark_integrity.py --check` fails on a fixture-lock mismatch (it only warned).
  `check_perf_gate.py` fails when its fixture is missing or has no files (it printed SKIP and passed).
- Corpus figures corrected: `pkg/github/actions.go:172` in github-mcp-server was triaged both TRUE_POSITIVE and FALSE_POSITIVE,
  so it was counted twice (94 entries for 93 findings, published as 93 TP / 1 FP). The duplicate is removed:
  92 TP / 1 FP (98.9%). `docs/CORPUS_STUDY.md` said "Zero false positives" while the triage recorded one; its
  current-measurement text is now generated from the entries.
- Known false negative recorded as a strict expected failure: authorising one value and acting on another
  (`authorize(attacker_id)` then `stripe.Refund.create(payment_intent=...)`) is reported as guarded.

## [1.5.0] — 2026-09-20

### Public corrections (Phase 1)

- Retracted the 0.06% claim (unit error: findings divided by call sites)
- CVE-2024-21552 rediscovery note (scanner matched sink, did not connect
  to agent boundary; human adjudication identified the path)
- DISCLOSURE_POLICY.md: pre-draft checks (NVD/OSV/GHSA), unsent drafts
  never committed to this repository
- Withdrew the 43%-52% recall bracket (three defects: direction bias,
  scope-as-adjudication, misclassified highest-weight case)
- README: replaced "Every claim above is machine-verified" with
  "Machine-verified package claims" (names only what verify-claims.yml
  actually verifies)

### Cache determinism fix (Phase 2 / D1)

- Capabilities now cached alongside findings (warm cache capability
  summary agrees with findings count)
- Declarative-guard suppression preserved on cache hit (follows from
  file content, which the cache key hashes)
- `entry_schema_version=2` in cache key (prior schema entries rejected)

### Default-exclude disclosure (Phase 3 / D10)

- Files excluded by default patterns (venv, build, tests/fixtures, test
  files) are now counted and the count is printed in every output path
- `default_excluded_count` field added to `ScanResult` and JSON output
- A file under `tests/fixtures/` is disclosed as excluded, not silent

### Re-adjudicated recall bracket (Phase 4)

- Pre-registered `ADJUDICATION_RULES.md` before any re-examination
- 16 Task-5 cases re-adjudicated: 2 moved to AGENT_REACHABLE, 14 to
  NOT_AGENT_REACHABLE, 0 stayed AMBIGUOUS (NOT one-directional)
- Brackets: (a) examples in scope: 27.6%-31.0%; (b) examples out of
  scope: 26.1%-29.4%
- LoadAndSearchToolSpec.load traced: load IS agent-facing but does NOT
  chain to drop_table_purge
- These are the historical Phase 4 labelled-sample brackets, not a fresh
  measurement of the release candidate after the later reachability fixes.
  Keep labelled-sample recall separate from synthetic benchmarks and the
  corpus-demonstrated architecture count.

### LLM output to sink (Phase 5.3)

- `LLM_OUTPUT_TO_SINK` mechanism documented as NOT COVERED in
  `docs/COVERAGE.md` with CVE-2024-21552 as motivating example
- `tests/challenge/CHALLENGE-005.yml` filed as open challenge

### README truth pass (Phase 6)

- Repository layer documented (default-on, --no-repository-analysis,
  disclosure counts)
- Cross-file guard protection tested: guard in caller NOT detected for
  sink in callee (documented limitation)
- Guard detection stated as AST ancestry (lexical), not CFG dominance
- Pre-commit rev pin updated (v1.2.0 → v1.4.0)
- Category mismatch fixed: 16/16/16 (detection table = component
  table = default_rules.json categories)

### Reconciliation ledger (Phase 3.1)

- `docs/RECONCILIATION-disclose-analysis-gaps.md`: 14 commits
  classified at that stage (3 PORTED, 2 SUPERSEDED, 9 NOT_PORTED).
  Later work shipped several of the items recorded there as unported.

### Bare-verb reconciliation (Task 4c, carried from main)

- `--resource-boundary` flag (opt-in, not default)
- Bare decorator names removed (`@get`, `@post`, `@patch` — prevents
  collision with `@patch` from `unittest.mock`)
- Qualified forms kept (`@app.get`, `@router.post`, `@org_router.get`)

### Subsequent reachability and reporting fixes (Phases 3.2, 5.1-5.2)

- Recognise supported MCP callback and local tool-list registration
  patterns, nested tool helpers, and bounded local helper chains.
  Regression fixtures include `r15_mcp_callback_registration.py`,
  `r16_local_list_registration.py`, and `r17_nested_tool_helper_call.py`.
- Local call-edge detail and followed/unfollowed counts are exposed;
  `--include-fixtures` permits an explicit fixture scan. Headline findings
  are deduplicated, call-on-a-call spelling is handled, and synthetic
  recall is reported by hop depth.
- `CHALLENGE-004` records the fixed bare-decorator collision.
- Corpus re-measurement is recorded with a 2026-09-21 measurement date.
  The committed snapshot is historical evidence; it does not replace
  the release checklist's verification of the current candidate.

### Remaining limitations and unfinished work

- General dynamic dispatch and cross-repository reasoning remain outside
  the supported local reachability patterns. `LLM_OUTPUT_TO_SINK` remains
  NOT COVERED, as described above.
- Fresh release-candidate corpus and installed-package verification must
  pass before publication; the historical recall brackets above have not
  been reweighted here to claim gains from the later fixes.
- Phase 7.3: branch report partially done (10 merged deleted, 67
  non-merged listed for human decision at the time of that report)


## [Unreleased]

### CI

- Fail the reusable PR scan workflow when the scanner exits unsuccessfully,
  rather than silently reporting a successful scan.

### Repository-level analysis: honesty disclosure

> **Correction note (2026-09-20):** A previous version of this entry
> stated the repository layer "resolved only 0.06% of transitive edges
> (2 followed, 3,297 unfollowed)." That ratio is a **unit error**:
> the numerator counts new findings emitted; the denominator counts
> unresolved call sites out of entry points (including external-library
> calls). Dividing findings by call sites produces a number with no
> physical meaning. The 0.06% figure has been removed. What is
> defensible: the repository layer is on by default, resolves same-file
> module-level calls, and catches 3/22 hand-verified AGENT_REACHABLE
> sinks. The `transitive_unfollowed_count` is not a resolution rate.

The repository-level analysis layer (call graph, symbol index, taint)
was enabled by default in v1.4.0. The unfollowed count was recorded on
`ScanResult` but not printed in most output paths — a directory scan
reported clean over unexamined edges with no indication.

**Fixed**: the `transitive_unfollowed_count` now appears in every
output path (pretty, list, json, sarif, markdown, html) — both in the
clean-scan case and when there are findings. The disclosure line:

> Repository analysis: N transitively-reachable sinks caught (would
> have been missed by per-file scan); N unresolved agent-entrypoint
> calls not followed (dynamic dispatch / external modules).

A CI gate (`tests/test_repository_disclosure_gate.py`, 8 tests)
asserts the disclosure appears when the repo layer is enabled and is
omitted when disabled (`--no-repository-analysis`).

### Same-file same-class method resolution

Ground truth (160-case labelled corpus): 12 of 14 confirmed
AGENT_REACHABLE cases are METHODS. 9 of 14 same-file. 8 single-hop.
The existing per-file reachability detector treats a sink in a
non-`@tool` method as not-reachable — a helper method called from an
agent-reachable entrypoint in the same class was invisible.

**Added** `detect_same_class_method_reachability()` in
`detectors/reachability.py`:
- Same-file, same-class ONLY (no cross-file, no inheritance, no
  dynamic dispatch)
- Resolves `self.x()` and `Class.x()` calls where `x` is a method in
  the same class body
- Ambiguous names (duplicate definitions) are skipped entirely
- BFS up to `max_hops=3` (configurable)
- Distinct signal `same_class_method(N_hops)` — MEDIUM confidence,
  below the HIGH confidence of a direct in-tool sink

**Validation** against the 22 AGENT_REACHABLE labelled cases:
- Before (per-file only): **0/22** caught
- After (with same-class): **3/22** caught
- The 3 caught are `LOCAL_HELPER_CALL` cases where the entrypoint and
  sink are in the same class with `self.x()` calls (crewai StagehandTool,
  superagi ApolloSearchTool, superagi SendEmailAttachmentTool)
- 3/22 is below the ceiling of 12-14 — we are not over-following

**Recall fixtures** added: `r11_same_class_method.py`,
`r12_same_class_multi_hop.py`, `r13_same_class_three_hops.py`.

### Recall bracket withdrawal (2026-09-20)

> **WITHDRAWAL:** The 43%–52% recall bracket published in commit `129b926`
> is **withdrawn**. Three defects invalidate it: (1) all 16 adjudications
> moved in one direction; (2) 6 of 16 are scope changes, not reachability
> judgements; (3) the highest-weight case was misclassified. The 14%–52%
> bracket stands pending re-adjudication under pre-registered rules. See
> [docs/RECALL.md](docs/RECALL.md) for the full withdrawal note.

### CVE-2024-21552 rediscovery note (2026-09-20)

The `superagi/agent/output_handler.py:180` `eval(assistant_reply)` case
identified in the ground-truth pass is
[CVE-2024-21552](https://nvd.nist.gov/vuln/detail/CVE-2024-21552) (CVSS 9.8,
public since 2024). The scanner matched the sink but did not connect it to
an agent boundary. See
[REDISCOVERY-CVE-2024-21552.md](research/reachability-ground-truth/REDISCOVERY-CVE-2024-21552.md).
No disclosure is required and none will be sent. The previously-committed
draft report has been removed.


## [1.4.0] — 2026-07-29

### Capability model

The scanner now records every agent-reachable consequential sink as a
Capability, including guarded ones (previously discarded). Four
observational states:

- **GUARD_FOUND** — a recognised guard dominates the analysed path
- **REVIEW_REQUIRED** — no recognised guard found
- **ACCEPTED_DECISION** — human adjudicated (future)
- **NOT_ANALYSED** — coverage gap

No state asserts safety, correctness, or absence of vulnerability.
"Guard found" means the scanner identified a dominating guard, not that
the guard is correct.

JSON output now includes `capabilities[]`, `capability_count`,
`guard_found_count`, `review_required_count` alongside existing
`findings[]`. Backward compatible — findings are unchanged.

### Resource-boundary entry points

FastAPI, Flask, Blueprint, and APIRouter route handlers are now
detected as reachable entry points. `@app.post("/run")`,
`@bp.route("/delete")`, `@router.get("/items")` etc. are recognised.
Control repos: 0 production findings.

### Terminal output

The default `scan` output now shows `YOUR AGENT'S BLAST RADIUS` with
capability counts (guard found, review required) before the finding
details. A repository with all capabilities guarded shows the
capability summary rather than "No findings."

### Test generation

`actenon-scan fix <file:line> --with-tests` generates two behavioural
tests: a refusal test (guard denies → sink not called) and an
authorised-execution test (guard allows → sink called). `--run-tests`
executes them. Test execution is NOT sandboxed — the risk is explicit.

### Single-source corpus figure

Version coherence check extracted into a testable function with four
conditions. Figure-drift check extended to CORPUS_RESULTS.md. Corpus
figure: 21/22 (95.5%), 1 recorded false positive (issue #81).

### Other

- README rewritten with capability-based output and "Your code stays
  local" / "No runtime required" positioning
- `actenon_scan/version_check.py`: testable version coherence function
- 464 tests (was 437 at v1.3.1)

## [1.3.1] — 2026-07-29

### Critical fix: silent zero-finding PR scans

The Action's `--changed-only origin/main` mode failed silently on every
pull request because `actions/checkout@v4` with default `fetch-depth`
does not fetch the base branch. The scan produced 0 findings, no SARIF
was uploaded, and no sticky comment was posted. This is the exact
failure mode the scanner exists to prevent — a green check on unscanned
code — in the path that matters most.

**Fix:** the Action now runs `git fetch origin <base_ref> --depth=1`
before scanning. The README and `install github` command now document
`fetch-depth: 0` as belt-and-braces.

Found by WO1.11 Phase 6 external verification against a scratch
repository consuming `uses: Actenon/actenon-scan@v1`.

### Other fixes from WO1.10-1.11

- Corpus triage gate fixed to allow recording unfixed false positives
- verify-claims pyproject-vs-PyPI check corrected (tag exists without
  PyPI version now fails)
- Release gate rewritten to use checkout-at-tag + `uses: ./`
- Release checklist created (`docs/RELEASE_CHECKLIST.md`)
- v1.3.0 release notes annotated with precision correction

## [1.3.0] — 2026-07-29

### TypeScript guard analysis rewritten (behaviour change)

TypeScript guard analysis was unsound before this release. Guard-name
substrings appearing in comments, imports, string literals or variable
names suppressed findings anywhere below them in the same file,
regardless of function boundaries. It has been rewritten with dominance,
binding and result-use analysis matching the Python and Go detectors.

TypeScript repositories may report findings that were previously
suppressed. Three sink-matching false positives were also fixed
(`handler.fetch`, `regex.exec`, arbitrary `.spawn` member calls), which
removes findings in the other direction. The net effect per repository
is not predictable in advance.

This is a minor version bump, not a patch, because a consumer running
`fail-on: high` in CI could go from green to red on an unchanged
codebase.

### Guard-state correctness (Work Orders 1.5–1.8)

- **TypeScript defeated-guard detection** — all five defeated-guard
  variants (result discarded, guard after sink, dead branch, split
  branch, try/catch swallow) now flag in TypeScript. Previously all
  were suppressed by the lexical heuristic. 640 lines of new guard
  analysis code ported from `go.py` and `guards.py`.
- **Go assert-style classification fix** — `_is_go_assert_style` used a
  substring match that misclassified `authorizeBool` (a boolean-returning
  function) as assert-style because `"authorize"` is a substring of
  `"authorizebool"`. Fixed with local resolution: the function
  definition is checked for `panic()` calls. The substring match is
  removed.
- **Python try/except dominance fix** — a guard inside a `try` body
  whose `except` handler catches a broad type (`Exception`,
  `BaseException`, or bare) with no re-raise no longer dominates the
  sink. The swallowing handler defeats the guard's raise.
- **Cross-language parity** — Python, TypeScript, and Go now agree on
  every defeated-guard variant. New parity test
  (`tests/test_guard_state_correctness.py`) compares guard outcomes, not
  just sink families.

### Bare-identifier sink pattern fixes (Work Orders 1.7–1.8)

- **`handler.fetch()` false positive fixed** — the NET-EGRESS rule
  matched bare `fetch`, which also matched member expressions like
  `handler.fetch(request)` (an MCP HTTP handler entry point, not
  outbound egress). Fixed with `bare_only_patterns`: the `fetch` pattern
  matches only the bare identifier `fetch(url)` or a member expression
  whose receiver is a recognised global (`window`, `globalThis`,
  `self`).
- **`regex.exec()` false positive fixed** — the EXEC-SHELL rule matched
  bare `exec`, which also matched `RegExp.prototype.exec(str)` (input
  validation, not shell execution). Fixed with `bare_only_patterns` +
  `global_receivers` (`child_process`, `cp`) + child_process import
  resolution. Bare `exec`/`spawn` imported from `child_process` still
  flags; bare `exec`/`spawn` not resolvable to a child_process import
  still flags (prefer false positive over false negative on
  HIGH-severity shell execution).
- **`pool.spawn()` false positive fixed** — same mechanism as `exec`.
  Arbitrary member expressions like `pool.spawn(n)` no longer flag.
- **Go `PAY-GENERIC-REFUND-GO` and `SECRET-READ-GO` receiver
  constraints** — both rules used `method_name` match with no
  `receiver_names` constraint, matching any method named `Refund`,
  `Charge`, `GetSecretValue`, etc. on any receiver. Fixed with
  receiver-name constraints (payment-like and secret-manager-like names).
- **TypeScript `PAY-GENERIC-REFUND` bare patterns** — `refund`,
  `createCharge`, `createRefund`, `issueRefund`, `processRefund` added
  to `bare_only_patterns` to prevent `order.refund()` collisions.

### GitHub Action

- **`fail-on-unsupported` input** — new Action input (default `false`).
  When set to `true`, the Action fails if any unsupported source files
  are found. This prevents a silent clean report on a repo the scanner
  could not fully read — the failure mode that produced the original Go
  incident.
- **JSON output version field** — JSON output now includes top-level
  `scanner` ("actenon-scan") and `version` fields, so any JSON output
  is attributable to a specific release without inspecting Action logs.

### Release gate (Work Order 1.5)

- **`release-gate.yml`** — new workflow that triggers on
  `release: published` and consumes
  `uses: Actenon/actenon-scan@<tag>` (the immutable tag, not `@v1`)
  against a fixture. Verifies: package identity, Go guard recognition,
  findings emitted, scanner version in JSON.
- **`release-v1-tag.yml` refactored** — `advance-v1` job now
  `needs: release-gate` and runs only on success. The v1 tag does not
  advance until the gate passes.
- **Tag-object cosmetic fix** — `git tag -a v1 -m "..."` instead of
  `git tag -f v1 "$RELEASE_TAG"`, so the tag object's `tag` field reads
  `v1`, not the release tag name.

### Corpus precision correction

The corpus figure moved through three states during the v1.3.0 release
cycle. The sequence, in order:

1. **21/23 (91%)** — WO1.6 triaged the github-mcp-server Go findings
   for the first time. Both were initially classified FALSE_POSITIVE.
   The corpus gate forbade FALSE_POSITIVE entries, so the figure
   dropped to 91%.

2. **22/22 (100%)** — WO1.9 suppressed server.go:286 with a rule fix
   (log/config file detection). actions.go:172 was reclassified from
   FALSE_POSITIVE to TRUE_POSITIVE to satisfy the gate, not on the
   merits. The figure returned to 100%.

3. **21/22 (95.5%)** — WO1.10 fixed the gate to allow recording unfixed
   false positives. actions.go:172 was reclassified back to
   FALSE_POSITIVE (recorded, tracking issue #81) on the merits: the
   function is not a registered tool handler, and the URL argument is
   not directly model-controlled. server.go:286 remains suppressed by
   the rule fix. The figure is 95.5%.

The v1.3.0 release notes described state 2 (100%). That was published
and has since been annotated with a correction note at the top of the
release body pointing to docs/CORPUS_STUDY.md for the current figure.
This CHANGELOG entry corrects the record going forward. The third
published correction is the drop to 95.5%, made possible by fixing the
gate that previously made recording a false positive impossible.

Full lineage: 63→51→30→28→21→22→21 (precision: 81%→100%→100%→91%→100%→95.5%).

### Tests

425 tests passing (was 374 at v1.2.0). New test files:
- `tests/test_guard_state_correctness.py` (29 tests) — cross-language
  guard-state parity.
- `tests/test_ts_lexical_suppression.py` (4 tests) — regression for the
  lexical-suppression bug.
- `tests/test_ts_fetch_rule.py` (5 tests) — `handler.fetch` fix.
- `tests/test_ts_exec_spawn_rule.py` (15 tests) — `exec`/`spawn`
  bare-pattern fix + global-receiver allowlist.
- `tests/benchmark/precision/p14_ts_handler_vocab.ts` — benchmark
  fixture exercising realistic TS handler code.

### Scanner version staleness check

`scripts/generate_corpus_study.py --check` now verifies that the
recorded scanner version in `corpus-triage.json` is not older than the
current package version, and that precision figures in `FINDINGS.md`
and `docs/CORPUS_RESULTS.md` agree with `corpus-triage.json`. This
prevents silent drift between the corpus measurement and the published
figures.

## [1.2.0] — 2026-07-27

### Inbound distribution infrastructure

- **`actenon-scan install github`** — new CLI command that generates a
  safe, non-blocking GitHub Actions workflow. Supports `--dry-run`,
  `--force`, `--blocking`, `--baseline`, `--config`. Detects Git root,
  refuses to overwrite without `--force`, writes atomically. Uses `@v1`
  stable tag, scoped permissions, no secrets. 14 automated tests.
- **README rewrite** — first screen now leads with "What can your AI
  agent do without permission?" and three clear routes: run locally,
  add to GitHub, request a reviewed scan. Reduced product-specific
  concepts before the first example.
- **Marketplace description** — updated to "See what your AI agent can
  change, delete, send, deploy or spend without an authority check."
- **DISCLOSURE_POLICY.md** — candidate vs confirmed status model,
  private-first process, publication consent, disputes, language rules.
- **SCAN_ME.md** — maintainer guide for requesting a reviewed scan,
  with request template and process description.
- **Scan request issue template** — `.github/ISSUE_TEMPLATE/scan-request.yml`
  with structured form for requesting scans, including publication
  preference and PR consent.
- **community-scans/** — directory structure for consented scan reports:
  README, TEMPLATE, JSON schema. Finding-status vocabulary: candidate,
  actenon_reviewed, maintainer_confirmed, disputed, false_positive,
  guard_outside_scope, accepted_risk, fixed.
- **Corpus corrections** — FINDINGS.md stale "30/30" corrected to
  "21/21" (matching the auto-generated CORPUS_STUDY.md). CHANGELOG
  historical entry corrected from "30 hand-triaged" to "21".
- **action.yml** — stale comment "install with typescript extra"
  corrected to "typescript and go extras".
- **External v1 Action test** — new `.github/workflows/external-v1-test.yml`
  workflow that tests `uses: Actenon/actenon-scan@v1` against a fixture
  project. Verifies package identity, Go guard recognition, finding count,
  SARIF generation, and non-blocking exit. Does NOT use the local checkout
  — exercises the remote Action reference.
- **lychee link check** — excluded the private actenon-cloud repo URL
  that was causing a persistent 404 failure.
- **CORPUS_RESULTS.md** — annotated as historical (v0.4.0 era). The
  authoritative source is docs/CORPUS_STUDY.md (auto-generated, CI-enforced).
- **COVERAGE.md TS matrix** — corrected: TypeScript has the same rule
  families as Python (the matrix was stale, marking TS gaps that don't
  exist in typescript.py).

## [1.1.4] — 2026-07-27

### Go sink coverage parity — 5 new rule families + parity test

Go sink coverage goes from 4 families to 9, matching Python's coverage.
Measured recall on the 18-call destructive Go corpus: 9/18 → 16/18
(the remaining 2 are os.Chmod/os.Chown, deliberately not ported).

### ITEM 1: Read existing rules before porting (report)

Read all 5 missing Python rule families. Key findings:
- DATA-DELETE-SQL distinguishes literal SQL from non-literal (variable =
  caller-controlled, always reports; literal SELECT-only not reported)
- PAY-STRIPE-REFUND and PAY-GENERIC-REFUND fire on call shape alone
- SECRET-READ matches cloud SDK method names (NOT os.Getenv)
- PROVIDER-SDK-CALL uses cross-product module × function matching

### ITEM 2: DATA-DELETE-SQL-GO

New SQL rule matching Python's DATA-DELETE-SQL semantics:
- Matches Exec, ExecContext, Query, QueryContext, QueryRow, QueryRowContext
  on *sql.DB and *sql.Tx (covers stdlib database/sql, sqlx, pgx)
- Receiver constraint: db, tx, stmt, conn, database, pool, sqlDB
- Literal SQL with DELETE/DROP/TRUNCATE → finding (destructive)
- Non-literal SQL (variable, concatenation) → finding (caller-controlled)
- Literal SELECT-only → NOT reported
- GORM's chainable API not covered (different shape; Raw/Exec covered
  via the SQL rule's method-name match)

### ITEM 3: Variant misses in existing families

Added to EXEC-SHELL-GO: syscall.Exec, syscall.ForkExec
Added to DATA-DELETE-OS-GO: os.Truncate, syscall.Unlink, syscall.Rmdir

os.Chmod and os.Chown: NOT ADDED. Decision: proposed as a future
cross-language family, not a Go-only rule. Adding it to Go only would
move away from parity. A model-controlled `os.Chmod(path, 0o777)` is
arguably consequential, but Python doesn't have this rule either.
Documented in COVERAGE.md.

### ITEM 4: Payments, secrets, provider SDK ported

- PAY-STRIPE-REFUND-GO: stripe-go method calls (Refund, New, Capture,
  Charge, Payout, Transfer) on receiver names (refunds, charges, etc.)
- PAY-GENERIC-REFUND-GO: bare method names (Refund, Charge, Transfer,
  etc.) on any receiver — same broad semantics as Python's name_call
- SECRET-READ-GO: cloud SDK methods (GetSecretValue, GetParameter,
  ReadSecret, GetSecret, ReadSecretData, GetSecretString). Does NOT
  match os.Getenv — that is ubiquitous in Go and would produce enormous
  noise. Same narrowing as Python (specific cloud SDK method names only).
- PROVIDER-SDK-CALL-GO: AWS/GCP/Azure SDK mutation methods
  (DeleteObject, DeleteBucket, TerminateInstances, etc.) on receiver
  names (client, svc, s3, ec2, etc.)

### ITEM 5: New rules inherit the full analysis pipeline

All new rules go through:
- Guard recognition (bare + method-call form, dominance, binding, result-use)
- Model-controlled-input ranking (v1.1.3 ranking applies)
- Tier assignment (production vs example)
- Explain IR (tree-sitter function name, not `<module-level>`)

Verified by the recall corpus test + the guard soundness suite.

### ITEM 6: Cross-language parity test

- `tests/test_go_parity.py`: three tests
  - `test_go_recall_corpus`: 18 destructive Go calls, expected 16/18 detected
  - `test_sink_family_parity`: fails when a family exists in one language
    and not another, unless the gap is registered with a reason
  - `test_go_rule_ids_match_declared_families`: catches rules in code
    but not in the parity map (and vice versa)
- `tests/fixtures/go/recall_corpus.go`: 18-call fixture with expected-
  detection annotations

This is the systemic fix for the "two code paths diverged" pattern that
caused three separate failures in this codebase.

### ITEM 7: Docs and re-baseline

- COVERAGE.md: added per-language sink family matrix showing which
  families are covered in Python/TypeScript/Go, with reasons for gaps
- README: updated sink-category line to note per-language coverage
- FINDINGS.md: updated with Go SDK tier-split reference scan data
- Re-baselined: no new findings on the 4 reference repos (the new rules
  fire on codebases that use SQL/payments/secrets/provider APIs, not on
  these repos)

| Repo | v1.1.3 | v1.1.4 | Change |
|---|---|---|---|
| anthropic-sdk-go | 6 (6 prod) | 6 (6 prod) | no change |
| go-sdk | 4 (1 prod, 3 ex) | 4 (1 prod, 3 ex) | no change |
| mcp-go | 4 (1 prod, 3 ex) | 4 (1 prod, 3 ex) | no change |
| github-mcp-server | 2 (2 prod) | 2 (2 prod) | no change |

Precision on anthropic-sdk-go: still 5/6 (skills.go:65 constant-path
delete, reported not suppressed — documented decision).

## [1.1.3] — 2026-07-27

### Ranking + documentation fixes

### ITEM 1 (BLOCKER): "Most exposed" now prefers findings with model-controlled inputs

The ranking previously used severity + confidence + destructiveness. A
finding with no model-controlled input on the path (e.g., a constant-path
delete) could be selected as the headline over a finding the model can
actually influence.

- `_most_exposed_rank` now includes "has model-controlled inputs" as the
  FIRST sort criterion (before severity). Findings WITH identified inputs
  rank higher than those WITHOUT.
- Uses the same call-text parse as the pretty reporter's spotlight
  (`_extract_params`), not a separate analysis — the ranking agrees with
  what the user sees.
- On anthropic-sdk-go: the headline changed from `skills.go:65 RemoveAll()`
  (no model-controlled inputs) to `skills.go:110 RemoveAll()` (has `dest`
  as a model-controlled input) — a sound true positive where the model
  influences the deletion path via the `skillID` parameter.

### ITEM 2: Constant-path deletes — reported, not suppressed (decision documented)

`os.RemoveAll(filepath.Join(e.Workdir, "skills"))` has no model-controlled
component on the analysed path, but the tool cannot verify that no other
call site reaches the same function with a model-controlled `Workdir`.

**Decision: REPORT.** Under-reporting is the worse error for this tool.
The ranking change (ITEM 1) demotes it below findings with identified
model-controlled inputs. Documented in COVERAGE.md.

### ITEM 3: Go guard vocabulary boundary documented

COVERAGE.md now lists:
- Which guard names are recognised (same vocabulary as Python, with
  camelCase matching)
- That method-call form is supported (`s.auth.Authorize(path)`)
- That `Allow` is deliberately excluded (rate.Limiter.Allow is not an
  authorization check)
- That custom guard names can be registered via `--guard` or
  `guard_patterns` in the config file — works for Go exactly as for Python

### ITEM 4: MCP SDK figures corrected with tier split

Both Go SDK repos are 1 production + 3 example, not 4 undifferentiated:

| Repo | Production | Example | Total |
|------|-----------|---------|-------|
| modelcontextprotocol/go-sdk | 1 (FP: hardcoded "myserver") | 3 | 4 |
| mark3labs/mcp-go | 1 (borderline: config-controlled) | 3 | 4 |

- go-sdk production finding is a **false positive** — `exec.Command("myserver")`
  with a hardcoded string. Recorded in FINDINGS.md.
- mcp-go production finding is **borderline** — `exec.CommandContext(ctx,
  c.command, c.args...)` in the stdio transport, config-controlled by design.
  Reported honestly; the scanner's conservative stance is documented.

### ITEM 5: Re-baselined

| Repo | v1.1.2 | v1.1.3 | Change |
|---|---|---|---|
| anthropic-sdk-go | 6 | 6 | no change (ranking only) |
| go-sdk | 4 | 4 (1 prod, 3 example) | tier split |
| mcp-go | 4 | 4 (1 prod, 3 example) | tier split |
| github-mcp-server | 2 | 2 | no change |

No finding counts changed. The ranking change (ITEM 1) affects which
finding is displayed as "Most exposed" but not the total count.

## [1.1.2] — 2026-07-27

### Go support upgrade — guard recognition, temp-file suppression, explain IR

This release closes three correctness gaps in Go support that were
identified by testing v1.1.1 against real Go agent codebases.

### ITEM 1 (BLOCKER): Go detector now recognises guards

The Go detector previously had zero guard analysis — every Go finding
printed "Guard evidence: none found on the analysed path" without any
search being performed. This was false for every Go finding the tool
had ever emitted.

- Reuses the guard vocabulary from `guards.py` (no parallel Go list).
  Handles Go's camelCase convention: `checkPermission` matches
  `check_permission`, `verifyToken` matches `verify_token`, etc.
- Matches Python semantics: dominance (guard on every path to sink),
  binding (shared identifiers), result use (error/bool checked).
- Defeated guards: `_ = authorize(path)` (error discarded) → WEAK.
  `if false { guard() }` → does not dominate. Nested func literal →
  does not dominate.
- Assert-style guards (`authorize`, `verify`, etc.) don't require
  binding — they conventionally panic regardless.
- False negatives are worse than false positives: if unsure, does NOT
  suppress.
- 8 soundness tests in `tests/test_go_guard_soundness.py`.

### ITEM 2: Temp-file false positives suppressed

Three of eight findings on anthropic-sdk-go were false positives from
deferred cleanup of self-created temp files. The variable passed to
`os.Remove` was assigned from `os.CreateTemp` or `.Name()` on its
result — not model-controlled.

- Suppresses `os.Remove`/`os.RemoveAll` when the argument is assigned
  from `os.CreateTemp`/`os.MkdirTemp`/`.Name()` within the same function.
- Anchored to the assignment source, NOT to the `defer` keyword or the
  string "tmp". A model-supplied path deleted in a defer is still a finding.
- `os.RemoveAll(filepath.Join(e.Workdir, "skills"))` (hardcoded subdirectory)
  is NOT suppressed — it's a known limitation, not a false positive.

### ITEM 3: explain IR works for Go

`explain` previously showed `<module-level>` (Python terminology) for
Go findings and `(none identified)` for model-controlled inputs,
contradicting the scan summary.

- `build_brief` now detects `.go` files and uses tree-sitter to extract
  the enclosing function name, caller-controlled parameters, and guard
  evidence.
- Go findings now show the real function name (e.g., `NewBashSession`)
  instead of `<module-level>`.
- The scan/explain contradiction on model-controlled inputs is resolved.

### ITEM 4: Re-baselined numbers

| Repo | Before (v1.1.1) | After (v1.1.2) | Change |
|---|---|---|---|
| anthropic-sdk-go | 8 | 6 | -2 (temp-file FPs suppressed) |
| modelcontextprotocol/go-sdk | 4 | 4 | no change (no guards found) |
| mark3labs/mcp-go | 4 | 4 | no change (no guards found) |
| github/github-mcp-server | 2 | 2 | no change (no guards found) |

No repo had a count increase from guard recognition (none of these
codebases use recognised guard names in agent-reachable functions).
The count decrease on anthropic-sdk-go is entirely from temp-file
suppression (ITEM 2).

The "Most exposed" finding on anthropic-sdk-go is now `bash.go:94
EXEC-SHELL-GO` — `exec.Command("/bin/bash", ...)` — a true positive
by design and the honest illustration of what the tool sees.

### Added — COVERAGE.md Go guard recognition section

Documents what Go guard recognition covers (assert-style, checked-error,
defeated-guard, dead-branch, nested-func-literal) and does not cover
(cross-file resolution, middleware-style, interface method). States the
false-negative boundary: if unsure, does NOT suppress.

### Tests

- `tests/test_go_guard_soundness.py`: 8 tests covering basic harness,
  defeated guards, dead branches, nested func literals, checked errors,
  unbound guards, temp-file suppression, and model-controlled-delete
  not-suppressed.
- Full suite: 356 passed, 10 skipped, 0 failed (was 348).

## [1.1.1] — 2026-07-27

### Regression fix release

v1.1.0 changed the CLI `--fail-on` default from `medium` to `none`,
which meant a scan that found 8 unguarded consequential actions exited
0 — passing CI silently. This is the false-assurance failure the tool
exists to close. v1.1.1 reverts the CLI default to `medium`.

### Fixed — CLI `--fail-on` default reverted to `medium`

- v1.1.0 changed the default to `none` to match `action.yml`. That was
  the wrong direction: the CLI has no other machine-readable signal, so
  its exit code IS the status. A scanner that finds findings and exits 0
  passes CI silently.
- The CLI default is now `medium` again (matching v1.0.0 and the
  near-universal SAST/linter convention: semgrep, bandit, eslint,
  shellcheck all fail on findings by default).
- `action.yml` stays at `none` — the Action has a sticky PR comment +
  SARIF upload, so findings stay visible even when the check is green.
  The two intentionally differ. Added comments in both `cli.py` and
  `action.yml` explaining why, so this doesn't get "fixed" back into
  alignment.
- README now documents the full exit code contract including the
  deliberate CLI/Action difference.

### Fixed — docs/COVERAGE.md stale Go claims

Every scan prints "See docs/COVERAGE.md for supported architectures and
analysis limits." v1.1.0 added Go support, but COVERAGE.md still said
"The scanner supports Python and TypeScript but not Go." A successful
Go scan directed the user to a document telling them Go was unsupported.

- Line 270: "Python and TypeScript/JavaScript" → "Python,
  TypeScript/JavaScript, and Go".
- Line 546: benchmark table `github-mcp-server | 0 (Go unsupported)` →
  `2 (Go)` — re-scanned the pinned SHA (eb088dfe) with 1.1.0, got 2
  findings across 131 Go files.
- Lines 565-570: "Limitation: Go-based MCP servers" section rewritten
  to "Go-based MCP servers (now supported)" with the actual findings
  listed.
- Line 589: coverage verdicts table "Go-based MCP mutation tools | NOT
  SUPPORTED" → "COVERED — NET-EGRESS-GO + FILE-WRITE-GO".
- docs/CORPUS_RESULTS.md: "Python and TypeScript" → "Python, TypeScript,
  and Go" (two locations).

### Fixed — Go findings no longer show Python decorator syntax

`report/pretty.py` `_decorator_or_function` previously guessed
`@mcp.tool() or @tool` based on the file PATH containing "tool" or
"/mcp" — with no language check. A Go finding in `tools/agenttoolset/
fs.go` rendered as "Reachable by: @mcp.tool() or @tool", displaying
Python decorator syntax while reporting on Go.

- `GoFinding` dataclass now carries a `reachability_reason` field
  populated by the detector (`agent_framework_import`,
  `tool_registration`, or both).
- `Finding` dataclass now carries the same field, threaded through from
  the Go detector via the engine.
- `_decorator_or_function` now renders the real reachability reason for
  Go findings ("tool registration (AddTool/RegisterTool)" or "agent
  framework import"). The path-based guess is now ONLY applied to `.py`
  files. TypeScript and other languages get a generic "agent entry
  point" rather than Python syntax.

### Added — regression test pinning the `--fail-on` default

- `test_fail_on_default_is_medium` — asserts the CLI source has
  `default="medium"`.
- `test_scan_with_findings_exits_nonzero_by_default` — end-to-end: a
  scan with medium-or-above findings exits 1 by default.
- `test_scan_with_findings_exits_zero_with_fail_on_none` — explicit
  `--fail-on none` still exits 0 (for triaged repos with baselines).

## [1.1.0] — 2026-07-27

### First-touch readiness release

This release captures three rounds of audit fixes (code-level,
end-to-end user-story, and three-persona first-touch) that close the
gap between "works on the happy path" and "works flawlessly end-to-end
when external users try it." 44 fixes total, 61 new regression tests,
347 tests passing (was 286).

### Added — public Python API

- New `actenon_scan.api` module re-exports the stable public surface:
  `scan_path`, `scan_path_parallel`, `auto_jobs`, `ScanResult`, `Finding`,
  `Ruleset`, `SinkRule`, `load_rules`, `load_default_rules`, `ConfigError`,
  `FileCache`, `get_default_cache_dir`. `from actenon_scan import scan_path`
  now works for integrators embedding actenon-scan as a library.
- `py.typed` marker added — integrators using mypy/pyright get type
  information from the public API. New `Typing :: Typed` classifier.
- `actenon_scan/__init__.py` now re-exports the most commonly used
  symbols (`scan_path`, `Finding`, `ScanResult`, `Ruleset`, `SinkRule`,
  `load_rules`, `load_default_rules`) with an explicit `__all__`.

### Added — cache relocation

- `ACTENON_SCAN_CACHE_DIR` env var overrides the cache directory.
- `--cache-dir` flag on `actenon-scan scan` overrides per-invocation.
- Default cache location moved from `.actenon-scan-cache/` inside the
  scanned directory (which polluted the workspace) to
  `${XDG_CACHE_HOME:-~/.cache}/actenon-scan/<target-hash>/` — keeps
  per-target caches separate without writing into the workspace.
  **Migration:** if you have a `.actenon-scan-cache/` directory in your
  repo, you can delete it; the cache will be recreated at the new
  location on the next scan. Add `ACTENON_SCAN_CACHE_DIR` to your CI
  env if you want the cache on a persistent volume.

### Added — community files

- `.github/ISSUE_TEMPLATE/{bug_report,feature_request,security_report}.yml`
- `.github/PULL_REQUEST_TEMPLATE.md` with the fixture-change-justification
  prompt built in.
- `.github/CODEOWNERS` — maintainer team owns security-critical paths.
- `.github/dependabot.yml` — weekly bumps for dev deps and GitHub Actions.
- `.github/FUNDING.yml` — placeholder for future sponsorship.

### Added — `--all` flag for explain / brief

- `actenon-scan explain --all --path .` explains every finding in one
  invocation. Previously a user with 50 findings ran 50 commands.
- `actenon-scan brief --all --path . --format markdown --output briefs.md`
  produces a single document with all findings.

### Added — `baseline` subcommand

- `actenon-scan baseline <path> --output baseline.json` generates a
  baseline from the current scan. Previously users had to hand-craft
  the JSON. `_cmd_adopt` referenced this subcommand but it didn't exist.

### Added — config-based custom sinks and reachability signals

- The config file's `sinks` and `reachability` keys are now documented
  in README. Users can add support for unrecognised agent frameworks
  (Haystack `@component`, DSPy `dspy.Module`, ControlFlow `@task`) via
  config alone — no code changes, no fork required. The loader already
  supported this; only the docs were missing.

### Added — SARIF rule metadata

- Each SARIF rule now has `helpUri` (per-rule link to
  `docs/COVERAGE.md#<rule-id-lowercased>`).
- Each SARIF rule now has `properties.tags` (`security`, `ai-agent`,
  `cwe-<n>`, `owasp-<id>`).
- Each SARIF rule now includes `properties.cwe` and `properties.owasp`
  from the SinkRule fields. GitHub Security tab "Learn more" links and
  CWE/OWASP filtering now work.

### Added — pre-commit hook for TypeScript and Go

- `.pre-commit-hooks.yaml` now declares separate `actenon-scan-typescript`
  and `actenon-scan-go` hooks with `additional_dependencies` so they
  actually install `tree-sitter-typescript` / `tree-sitter-go` in
  pre-commit's isolated venv. Previously the hooks ran but silently did
  nothing (every file was "unsupported").

### Added — `[project.urls]` in pyproject.toml

- PyPI sidebar now shows Homepage, Documentation, Source, Issues,
  Changelog, Security links.

### Added — Cloudflare Worker

- `wrangler.toml` + `workers/docs.js` — minimal Worker that 301-redirects
  to the GitHub repo. Makes the Cloudflare Workers and Pages GitHub App
  build succeed on every push (was failing on every commit since the
  app was installed).

### Changed — `--fail-on` default is now `none`

- Previously `actenon-scan scan .` defaulted to `--fail-on medium`,
  which meant a new user with 5 medium findings saw exit 1 and assumed
  the tool crashed. The CLI now defaults to `--fail-on none` (matching
  `action.yml`'s default). CI users who want fail-on should pass
  `--fail-on medium` or `--fail-on high` explicitly.

### Changed — `init` merges instead of overwrites

- `actenon-scan init` now reads the existing `.actenon-scan.json` and
  MERGES suggested `guard_patterns` into it (deduped). The `exclude`,
  `sinks`, and `reachability` keys are preserved. Previously `init`
  silently overwrote the config, destroying these keys. Use `--force`
  to restore the old overwrite behaviour.

### Changed — `fix` indentation for nested-block sinks

- `actenon-scan fix` now inserts the guard at the SINK's own indentation
  when the sink is inside a `with`/`for`/`try`/`if` block, not at the
  enclosing function's body indent. The previous behaviour placed guard
  comments in the middle of the nested block, and when uncommented the
  guard would run BEFORE the block was entered (e.g. before
  `browser = p.chromium.launch()`), so the guard could not actually
  guard the sink.

### Changed — `fix --mode actenon` uses the real actenon-kernel API

- Previously the actenon mode inserted `from actenon import verify_proof`
  — but no `actenon` package exists on PyPI. Applying `fix --mode actenon
  --apply` broke user code with `ModuleNotFoundError`. Now uses
  `from actenon_kernel import verify_pccb` (the real package + function).

### Changed — `fix --mode guard` and `--mode approval` emit calls

- Previously both modes emitted pure TODO comments. Now they emit actual
  calls (commented out): `# authorize(action="...")` for guard,
  `# approved = await request_approval(action="...")` for approval.
  The user uncomments when wiring up the function; the structure is
  already in place.

### Changed — `fix` refuses non-Python files safely

- `actenon-scan fix app.ts:7` previously inserted Python syntax (`#`
  comments, `raise PermissionError`) into the `.ts` file. Now refuses
  with a helpful note pointing to the issue tracker.

### Changed — `--changed-only` covers TypeScript and Go files

- Previously `--changed-only` only picked up `.py` files. The GitHub
  Action uses `--changed-only`, so changed `.ts`/`.go` files in a PR
  were silently skipped — contradicting the README's "Parses Python,
  TypeScript, and Go" promise. Now `.ts`/`.tsx`/`.js`/`.jsx`/`.mjs`/
  `.cjs`/`.go` files are all included.

### Changed — `--changed-only` no longer silently degrades to a full scan

- Previously, an empty git diff (the common CI case on a clean working
  tree) caused `--changed-only` to silently run a full scan. Now it
  prints a warning and exits 0 with an empty result.

### Changed — action.yml sticky PR comment actually posts

- The sticky-PR-comment step's env block now sets `FINDINGS_COUNT`
  (was missing — the heredoc always exited at "No findings — skipping").
- `PR_NUMBER` is now passed explicitly from `github.event.pull_request.number`
  (was parsed from `GITHUB_REF` as `"merge"` instead of the actual number).

### Changed — action.yml installs `[typescript,go]` extras

- Previously the action installed only `[typescript]`, so Go files in PRs
  were silently treated as unsupported. Now installs `[typescript,go]`,
  matching the README's "Parses Python, TypeScript, and Go" headline.

### Changed — cache no longer bypasses baseline suppression

- Previously, when the content-hash cache hit, findings were appended
  to the result WITHOUT applying baseline or inline-suppression checks.
  A user who ran `scan .`, then `baseline .`, then `scan . --baseline
  baseline.json` would see all findings still. The cache-hit path now
  re-applies baseline + suppression from the CURRENT sets on every hit.

### Changed — `__version__` reads pyproject.toml as fallback

- When running from a source checkout without install, `__version__`
  previously returned `"0.0.0+unknown"` despite the comment claiming
  it read `pyproject.toml`. Now it actually reads `pyproject.toml`.
  `--version` and the SARIF `tool.driver.version` field no longer lie
  when running from source.

### Changed — `_parse_location` rejects negative line numbers

- `actenon-scan explain app.py:-1` previously ran a full scan and
  returned "No finding at app.py:-1." — wasteful and misleading. Now
  exits 2 with a clear error.

### Changed — parallel scan honours cache and `on_finding`

- `scan_path_parallel` now accepts `cache` and `on_finding` parameters.
  Previously the CLI took the parallel branch and silently dropped both.
  The cache is now passed through to workers (each gets its own
  `FileCache` pointing at the same directory); `on_finding` fires in
  the parent after the merge.

### Changed — README suppression example syntax

- The README documented `# actenon-scan: suppress RULE-ID` but the code
  only matched `# actenon-scan: ignore[RULE-ID]`. Both syntaxes are now
  accepted.

### Changed — README pre-commit `rev` updated to `v1.1.0`

- Was pinned to `v0.8.0` — users copying the snippet pinned to a
  version that didn't ship the v1.0 features advertised in the same
  README.

### Changed — pyproject.toml classifier to `Production/Stable`

- Was `Development Status :: 4 - Beta` on a 1.0.0 package.

### Changed — README "8 categories" → "16 categories"

- The "What's in this repo" table said "Default rules (8 categories)"
  but the actual `default_rules.json` has 16. Now correct. Added
  `BROWSER` and `PROVIDER` rows to the consequence table.

### Fixed — BOM-prefixed Python files

- A file starting with a UTF-8 BOM (Windows convention) was
  misclassified as `SyntaxError` and silently missed. The engine now
  reads with `encoding="utf-8-sig"` which strips the BOM.

### Fixed — Windows backslash path matching

- `_glob_match` now normalizes `rel_path.replace("\\", "/")` so glob
  patterns like `tests/fixtures/**` match `tests\fixtures\x.py` on
  Windows. Previously Windows users scanning repos with test fixtures
  got all the false positives the excludes were designed to suppress.

### Fixed — SARIF tool driver version

- Was hardcoded to `"0.1.0"`. Now uses `__version__`.

### Fixed — README broken fragment links

- `#github-action`, `#output-formats`, `#what-scan-does-not-do` all
  pointed at non-existent anchors. Now point at the real section IDs.


## [1.0.0] — 2026-07-25

### Marketplace release

- GitHub Action marketplace-ready: sticky PR comments, SARIF upload, changed-files scope, pinned version, fail-on: none default.
- Blast-radius summary as the default CLI output.
- `actenon-scan explain <file:line>` — execution-path analysis.
- `actenon-scan fix <file:line>` — neutral remediation diffs (guard → approval → Actenon).
- `actenon-scan brief <file:line> --format markdown` — one-page outreach report.
- Self-contained HTML and Markdown reports.
- Content-hash cache for fast re-runs.
- Receiver-origin resolution for chained calls (psycopg2.connect().cursor().execute()).
- PyGithub repository-mutation coverage (REPOSITORY-MUTATION, GITHUB-REST-MUTATION).
- External email coverage (SMTP_SSL, SES send_raw_email, SendGrid, Resend, Postmark).
- `.actenon-scan.json` auto-detection for repos with test fixtures.
- Self-scan reports clean on own repository (verify-claims enforced).
- CORPUS_STUDY.md: 25 repos, 23K files, 21 hand-triaged findings (corrected from initial 30), 51/63 initial FP rate documented.
- 276 tests, 14 CI gates, machine-verified README claims.

## [0.8.0] — 2026-07-25

### What changed for you

- **Scans are roughly twice as fast** on machines with 8 or more cores, and
  ~30% faster everywhere else. A 1,954-file repository (langchain) goes from
  2.8s to 0.96s on a 10-core machine, and from ~7.4s to ~5.7s on a 4-core CI
  runner.
- **Three classes of false positive are gone.** If scan previously flagged
  documentation scripts, cookbook setup code, or agent-to-agent messaging, it
  no longer does.
- **A guard that returns a decision you ignore is now caught.** Previously
  some of these were reported clean.
- **`--changed-only` is fast enough for a pre-commit hook**: ~150ms for a
  1-3 file diff, down from ~720ms.

### Fixed — false positives

Measured across 25 pinned real repositories (21,308 Python files, 2,168
TypeScript). As shipped, v0.7.0 produced 63 findings on that corpus, 12 of
them in non-agent control libraries. It now produces 30, all hand-triaged
true positives, and **zero** in the controls.

- **Documentation and tooling scripts.** `playwright` and `selenium` were
  treated as agent frameworks, so every screenshot script that imported them
  and started a dev server was flagged. Driving a browser is not agent
  reachability. (12 findings, all in FastAPI.)
- **Module-level setup code.** A sink at module scope in a file that imports
  an agent framework was reported. Module-level code runs at import time and
  cannot be selected by an LLM, so it is not agent-reachable — the same
  reasoning already applied to `if __name__ == "__main__":` blocks. This
  signal produced 19 findings on the corpus and **none** of them were real.
  Recoverable with `reachability.module_level_reachability`. (19 findings.)
- **Agent-to-agent messaging.** `send_message` on an A2A client or an internal
  event bus is inter-agent transport, not a consequential side effect.
  Genuine Slack and email sends still fire. (2 findings.)

### Fixed — false negatives

- **Guard style is resolved by definition, not by name.** A guard whose result
  you discard is safe only if it raises. The same function name is written
  both ways in real code — `check_permission` that returns a bool and
  `check_permission` that raises — so classifying by name reported the
  returning-and-ignored form as clean. Scan now reads the guard's body. When
  the guard is imported and cannot be read, it resolves to WEAK rather than
  being assumed safe.

### Performance

- Roughly 2x faster on the serial path: a detector pass was running on every
  file and having its result discarded on two thirds of them, and an identical
  parent-map was being built twice per file.
- `--jobs N` for parallel scanning, defaulting to automatic. **It parallelises
  only where that was measured to help** — 8+ cores and 250+ files — because
  parallel-by-default was ~10% *slower* on 2-4 core CI runners. `--jobs N`
  always overrides. Findings are identical in either mode.
- `--changed-only` no longer walks the whole repository before filtering to
  the diff.

### Added — verification

- A 25-repository precision corpus pinned by commit SHA, with every finding
  hand-triaged and a CI gate that fails on any false positive, any untriaged
  finding, or any finding in a control library.
- `docs/COVERAGE.md` is now a contract CI enforces: an architecture may be
  marked COVERED only when a hand-triaged true positive exists on real code.
  A synthetic fixture is not sufficient.
- A perf gate that fails if the default scan mode is ever slower than serial.
- A monthly corpus-freshness job that diffs the pinned SHAs against upstream
  HEAD and files a tracking issue. It never edits a pin or a verdict.

### Known limitations

- Corpus-demonstrated recall is **3 of 7** architectures. The other four fire
  on synthetic fixtures but have not yet been shown to fire on real code, and
  are documented as PARTIAL or NOT COVERED rather than counted.
- Scan cannot verify that a guard is *bound* to the action it precedes. That
  binding is cryptographic and can only be checked at execution time. See
  `docs/COVERAGE.md`.

## [0.4.0] — 2026-07-24

### Fixed — the adoption blocker

- **Guard vocabulary expanded from ~50 to 145 patterns.** The original
  ~12 generic guard names (`authorize`, `check_permission`, etc.) caused
  100% false positives on security-mature teams using their own naming
  conventions (`assert_can`, `policy_gate`, `audit_and_allow`, `can_user`,
  `enforce_policy`, `guard_action`). This was the single highest-churn
  defect: the most security-mature teams — the best prospects — got the
  worst experience and uninstalled. The expanded vocabulary covers:
  - Assertion-style: `assert_can`, `assert_allowed`, `assert_authorized`, etc.
  - Policy gates: `policy_gate`, `guard_action`, `audit_and_allow`, etc.
  - MCP-native approval: `ctx.elicit`, `elicitation`, `request_elicitation`
  - LangChain.js: `HumanApprovalCallbackHandler`, `HumanInTheLoopMiddleware`
  - Vercel AI SDK: `requireConfirmation`, `confirm_action`
  - Framework-specific: `Depends`, `current_user`, `require_admin`, etc.

- **Config errors never crash.** Three plausible config attempts that
  previously crashed with raw tracebacks now produce clean messages with
  the accepted schema:
  - `{"guards": {"patterns": [...]}}` — now parsed correctly (was crash)
  - `{"guard_patterns": [...]}` — works (was already correct)
  - TOML files — rejected with "use JSON or YAML" (was crash)
  - Invalid JSON — prints schema hint, not traceback

### Changed

- The remediation hint in findings now says "register it with
  `scan --config`" with the accepted schema available on any config error.
- `ConfigError` is a new exception class that carries the schema example.
  The CLI catches it and exits with code 2 (not 0 or 1).

## [0.3.1] — 2026-07-24

### Fixed

- **TypeScript test-file exclusion** — `.test.ts`, `.spec.ts`, `.test.js`,
  `.spec.js`, and files in `__tests__/` / `__mocks__/` directories are now
  excluded from scanning, matching the Python analyser's `test_*.py` /
  `*_test.py` exclusion. The three TypeScript false positives in the
  official MCP servers repo were all in `structured-content.test.ts`
  (beforeEach/afterEach cleanup using `fs.writeFile` and `fs.rm`).
  With this fix, the triaged rate on the MCP servers repo goes from
  2 TP / 3 FP to **2 TP / 0 FP**.
- **`__version__` hardcoded to 0.2.3** — `actenon-scan --version` reported
  0.2.3 while `pip show` and `importlib.metadata` said 0.3.0. Now derived
  from `importlib.metadata.version("actenon-scan")`. Added to the
  `verify-claims` gate so this class of drift cannot recur.

## [0.3.0] — 2026-07-24

### Added

- **TypeScript and JavaScript analysis** behind the `[typescript]` extra.
  Install with `pip install "actenon-scan[typescript]"`. Uses tree-sitter
  with prebuilt wheels (~1 MB, no compiler, no Node). The base install
  remains zero-runtime-dependency. Covers .ts, .tsx, .mts, .cts, .js,
  .jsx, .mjs, .cjs. Same rule IDs and categories as Python — output is
  language-agnostic. Sink detection, reachability (MCP/LangChain.js),
  and guard detection ported from Python.
- **Unsupported-file reporting** (safety fix). Scanning a directory of
  .ts files without the extra now reports "N file(s) NOT scanned —
  install with pip install actenon-scan[typescript]" instead of the
  dangerous "No findings. Scanned 0 file(s)." New `--fail-on-unsupported`
  flag (default off). JSON output gains `scanned`, `unsupported`, and
  `errored` top-level keys.
- **Base-install CI job** that verifies the zero-runtime-dependency
  guarantee on every PR.

### Fixed

- **DEPLOY-K8S false positive** — was matching `client.X.create` on ANY
  object named `client`. Now constrained to genuine Kubernetes surfaces
  (kubernetes client API methods, kubectl CLI). Real-world false positives
  in crewai and langchain fixed.
- **DATABASE-ORM-MUTATE false positive** — was matching generic `session.create`,
  `db.create`. Now uses qualified_call with specific ORM method signatures.
- **COMMUNICATION-SEND false positive** — was matching `message.create` with
  generic `create` func pattern. Now uses specific communication SDK methods.
- **DATA-DELETE-SQL risk-model inversion** — was matching the SQL literal
  text and missing variable SQL (the strictly more dangerous case). Now
  matches the SINK (.execute/.executemany/.executescript) regardless of
  whether the SQL is literal or variable. Literal SELECT-only not reported.
- **s3.delete_objects** and other boto3 destructive calls now detected.
  Added: delete_objects, delete_db_instance, delete_table, delete_stack,
  delete_topic, delete_queue, and more.

### Changed

- Rule audit completed: every attr_call rule checked for the same
  loose-pattern defect as DEPLOY-K8S. Results documented in
  `tests/test_rule_audit.py`.

## [0.2.3] — 2026-07-24

### Fixed (release-blocking)

- **Crash in `_find_declarative_guarded_classes`** on any plain constructor
  call like `Tool(dependencies=[auth])` when `constructor_params` was
  configured. `ast.Name` exposes `.id`, not `.name` — only `ClassDef`/
  `FunctionDef` have `.name`. This zeroed out 7 of 14 repos in the v0.2.2
  validation run: any file containing a plain-Name constructor call with
  a `constructor_params` kwarg (`dependencies`, `permissions`, `auth`,
  `authorizer`, `permission_classes`, etc.) raised `AttributeError` and
  aborted the scan. Fix: use `.id` for `ast.Name`, `.name` for
  `ast.Attribute`.

### Added

- **`verify-claims` Makefile target and CI gate** — machine-enforces every
  claim the README makes about the package itself (zero runtime deps, badge
  sync, install instructions, ecosystem table). For a trust product, one
  falsified claim costs more than ten missing features.

### Changed

- Link-check CI is green (162 internal links across five repos, zero broken).
- Ecosystem table rendered from `ecosystem.yaml` (WO-2).
- License and version metadata aligned with reality (WO-11).

## [0.2.2] — 2026-07-23

### Added

- Precision recovery for guard detection.
- Declarative guard support (constructor-based guards).
- Tiered example corpus.
- Corpus gate for CI.

### Known issues (fixed in 0.2.3)

- Crashes on plain constructor calls with `constructor_params` configured
  (`AttributeError: 'Name' object has no attribute 'name'`).

## [0.2.1] — 2026-07-23

### Fixed

- Precision regression — `qualified_call` matching and safe corpus
  selection to eliminate false positives seen in OpenHands evaluation.

## [0.2.0] — 2026-07-23

### Added

- Agent-native sink rules.
- Framework reachability analysis.
- Validation corpus for regression testing.

## [0.1.8] — 2026-07-23

### Fixed

- crewAI false positives — precise matching + reachability gate.

## [0.1.7] — 2026-07-23

### Added

- Auto-detect venvs by `pyvenv.cfg` marker file.

## [0.1.6] — 2026-07-23

### Changed

- Ignore venv/build dirs; exclude tests from wheel.

## [0.1.5] — 2026-07-23

### Fixed

- `__version__` string to match `pyproject.toml`.
- Drift gate test: accept PyPI version constraint (not just git URL).
- PyPI publish: replace git URL dep with PyPI version constraint.

## [0.1.4] — 2026-07-22

### Fixed

- Root-level file scanning.
- Added agent-tool-boundary docs and tests.

### Changed

- README badge accuracy tightened.
- README expanded: full ecosystem surface, framework adapters, incident
  library, signed receipts, dual placement, badges.

## [0.1.1] — 2026-07-22

### Added

- `--version` flag.

## [0.1.0] — 2026-07-22

### Added

- Initial `actenon-scan` v1 — execution gap scanner.
- Static-analysis engine for consequential action detection.
- Guard pattern matching.
- SARIF output for GitHub Security tab.
- Baseline files for incremental scanning.

---

*Note: versions prior to 0.1.0 were pre-release development. The changelog
was backfilled from git log; entries before 0.1.0 are not reconstructed
because the commit history does not contain structured release notes for
that period.*
