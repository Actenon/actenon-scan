"""Blast-radius summary helpers.

Work Order 2, Part 1: the default output leads with a map of the
consequential actions an agent can reach without a dominating authority
check. This module provides the reusable grouping, ranking, and
consequence-labelling helpers consumed by:

  - the default pretty formatter (blast-radius summary)
  - the list formatter (old linter-style output, via --format list)
  - HTML and Markdown reports
  - PR comments

Design constraints:
  - RULE 5: detection must not change. These helpers only GROUP and
    RANK existing findings; they do not filter, add, or reclassify.
  - RULE 7: wording must not overstate impact. Use "No dominating
    authorization check was identified in the analysed path" rather
    than absolute claims.
  - Part 1.4: the most-exposed ranking is deterministic and documented.
"""

from __future__ import annotations

import re

from collections import OrderedDict
from dataclasses import dataclass

from actenon_scan.engine import Finding, ScanResult


# ---------------------------------------------------------------------------
# Consequence labelling.
#
# Maps internal category names to user-facing consequence labels. Multiple
# internal categories can map to the same user-facing label (e.g.,
# `code_execution` and `shell_execution` both map to EXECUTION).
# ---------------------------------------------------------------------------

_CATEGORY_TO_LABEL: dict[str, str] = {
    "repository_mutation": "REPOSITORY",
    "vcs_mutation": "REPOSITORY",
    "payments": "MONEY",
    "data_destruction": "DATA LOSS",
    "database_mutation": "DATABASE",
    "database_read": "DATABASE",
    "code_execution": "EXECUTION",
    "shell_execution": "EXECUTION",
    "network_egress": "EGRESS",
    "communication": "MESSAGING",
    "identity_change": "IDENTITY",
    "access_control": "IDENTITY",
    "credential_access": "SECRETS",
    "file_mutation": "FILE",
    "browser_action": "BROWSER",
    "deployment": "DEPLOYMENT",
    "provider_sdk": "PROVIDER",
}


def consequence_label(category: str) -> str:
    """Map an internal category to a user-facing consequence label.

    Unknown categories fall back to the category uppercased.
    """
    return _CATEGORY_TO_LABEL.get(category, category.upper().replace("_", " "))


# Display order for consequence groups in the blast-radius summary.
# Groups not in this list are appended alphabetically.
_DISPLAY_ORDER = [
    "REPOSITORY",
    "MONEY",
    "DATA LOSS",
    "EXECUTION",
    "DATABASE",
    "EGRESS",
    "MESSAGING",
    "IDENTITY",
    "SECRETS",
    "DEPLOYMENT",
    "FILE",
    "BROWSER",
    "PROVIDER",
]


def _display_order_key(label: str) -> tuple[int, str]:
    """Sort key for consequence labels: known order first, then alphabetical."""
    try:
        idx = _DISPLAY_ORDER.index(label)
    except ValueError:
        idx = len(_DISPLAY_ORDER)
    return (idx, label)


# ---------------------------------------------------------------------------
# Blast-radius grouping.
# ---------------------------------------------------------------------------


@dataclass
class ConsequenceGroup:
    """A group of findings sharing a user-facing consequence label."""

    label: str
    findings: list[Finding]
    rule_ids: set[str]

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def method_summary(self) -> str:
        """A short comma-separated summary of the methods involved.

        Uses the final method name from each finding's call_text (the
        method actually being invoked) to give the reader a quick sense
        of what the agent can do. For chained calls like
        ``g.get_repo(repo).create_file(...)``, this extracts
        ``create_file`` rather than ``get_repo``.
        """
        methods: list[str] = []
        seen: set[str] = set()
        for f in self.findings:
            method = _extract_method_name(f.call_text)
            if method and method not in seen:
                seen.add(method)
                methods.append(method)
        return ", ".join(methods[:6])  # cap at 6 for width


def group_by_consequence(findings: list[Finding]) -> "OrderedDict[str, ConsequenceGroup]":
    """Group findings by user-facing consequence label.

    Returns an OrderedDict sorted by display order (known labels first,
    then alphabetical). Each group's findings are sorted by the
    most-exposed ranking (see `_most_exposed_rank`).
    """
    groups: dict[str, ConsequenceGroup] = {}
    for f in findings:
        label = consequence_label(f.category)
        if label not in groups:
            groups[label] = ConsequenceGroup(
                label=label, findings=[], rule_ids=set()
            )
        groups[label].findings.append(f)
        groups[label].rule_ids.add(f.rule_id)

    # Sort findings within each group by most-exposed rank.
    for g in groups.values():
        g.findings.sort(key=_most_exposed_rank)

    # Sort groups by display order.
    sorted_groups = OrderedDict(
        sorted(groups.items(), key=lambda kv: _display_order_key(kv[0]))
    )
    return sorted_groups


# ---------------------------------------------------------------------------
# Most-exposed ranking (Part 1.4).
#
# Deterministic ranking. Considers:
#   1. has model-controlled inputs (findings WITH identified inputs rank
#      higher than those WITHOUT — a finding the model can actually
#      influence is more exposed than one with no model-controlled path)
#   2. severity (HIGH > MEDIUM > LOW)
#   3. confidence (high > medium > low)
#   4. destructive/irreversible consequence (DATA LOSS > others)
#   5. stable file/line ordering (final tie-break)
#
# Does NOT introduce arbitrary scoring. The ranking is purely ordinal.
#
# ITEM 1 (v1.1.3 audit): the "has model-controlled inputs" signal is
# computed from the same call-text parse that the pretty reporter's
# spotlight uses (_extract_params). The explain IR (build_brief) may
# find more parameters via AST analysis, but the ranking must agree
# with what the summary displays — not with a deeper analysis the user
# hasn't seen yet.
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
_CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}
_DESTRUCTIVE_LABELS = {"DATA LOSS", "DATABASE", "REPOSITORY"}


def is_literal_argument_value(value: str) -> bool:
    """True when a call argument's source text is a plain constant.

    ``branch="main"`` passes a constant: the keyword name ``branch`` is not
    a model-controlled input. Shared by the summary display and the
    most-exposed ranking so the two always agree. f-strings interpolate
    values, so they are never treated as constants.
    """
    v = value.strip()
    if not v:
        return False
    prefix = v[: len(v) - len(v.lstrip("bBrRuU"))]
    if len(prefix) <= 2 and v[len(prefix):][:1] in ("'", '"'):
        return True
    return v in ("True", "False", "None") or _NUMBER.fullmatch(v) is not None


_NUMBER = re.compile(r"[+-]?(\d[\d_]*\.?[\d_]*|\.\d[\d_]*)([eE][+-]?\d+)?j?")


def _has_model_controlled_inputs(f: Finding) -> bool:
    """Check whether the finding has identified model-controlled inputs.

    Uses the same call-text parse as the pretty reporter's spotlight
    (_extract_params in pretty.py). This is intentionally the SAME source
    as what the user sees in the summary, not the deeper explain IR —
    the ranking must agree with the displayed information, not with an
    analysis the user hasn't seen yet.
    """
    # Inline the same logic as pretty._extract_params to avoid a circular
    # import (pretty imports from blast_radius).
    if "(" not in f.call_text:
        return False
    paren_start = f.call_text.index("(")
    depth = 0
    paren_end = len(f.call_text)
    for i in range(paren_start, len(f.call_text)):
        if f.call_text[i] == "(":
            depth += 1
        elif f.call_text[i] == ")":
            depth -= 1
            if depth == 0:
                paren_end = i
                break
    args_text = f.call_text[paren_start + 1 : paren_end]
    for arg in args_text.split(","):
        arg = arg.strip()
        if not arg:
            continue
        # Keyword arg with a name, unless its value is a plain constant
        if "=" in arg:
            if is_literal_argument_value(arg.split("=", 1)[1]):
                continue
            return True
        # Positional arg that's a simple identifier (not a literal)
        if arg.isidentifier():
            return True
    return False


def _most_exposed_rank(f: Finding) -> tuple[int, int, int, int, str, int]:
    """Sort key for the most-exposed ranking (lower = more exposed).

    1. has model-controlled inputs (findings WITH inputs first)
    2. severity (HIGH first)
    3. confidence (high first)
    4. destructive consequence (DATA LOSS/DATABASE/REPOSITORY first)
    5. file path (stable alphabetical)
    6. line number (stable ascending)
    """
    label = consequence_label(f.category)
    return (
        0 if _has_model_controlled_inputs(f) else 1,
        _SEVERITY_RANK.get(f.severity, 3),
        _CONFIDENCE_RANK.get(f.confidence, 3),
        0 if label in _DESTRUCTIVE_LABELS else 1,
        f.file,
        f.line,
    )


def select_most_exposed(findings: list[Finding]) -> Finding | None:
    """Select the single most-exposed finding for the summary spotlight.

    Returns ``None`` when there are no findings.
    """
    if not findings:
        return None
    return min(findings, key=_most_exposed_rank)


# ---------------------------------------------------------------------------
# Honesty statement for clean scans (Part 1.5).
# ---------------------------------------------------------------------------

CLEAN_SCAN_STATEMENT = (
    "No supported unguarded consequential-action paths were identified."
)

CLEAN_SCAN_LIMITATIONS = (
    "What this scan verified: supported source files were parsed and analysed "
    "for agent-reachable consequential actions without a dominating authority "
    "check.\n"
    "What this scan did not verify: unsupported languages, files outside the "
    "scan target, guards outside the analysed path, external reachability, or "
    "practical exploitability.\n"
    "See https://github.com/Actenon/actenon-scan/blob/main/docs/COVERAGE.md "
    "for supported architectures and analysis limits."
)


# ---------------------------------------------------------------------------
# Incomplete-analysis disclosure, shared by every output format.
#
# A supported file that fails to parse (SyntaxError, a newer Python than the
# one Scan runs on, a decode error) is never analysed, and neither is anything
# the cross-file pass would have found if that pass fails. A report that says
# "no findings" or "supported source files were parsed and analysed" without
# saying so overstates its coverage. These helpers give every format the same
# facts in the same words. They never change findings or exit codes.
# ---------------------------------------------------------------------------

REPOSITORY_ANALYSIS_ERROR = "<repository-analysis>"

_VERIFIED_COMPLETE = (
    "supported source files were parsed and analysed for agent-reachable "
    "consequential actions without a dominating authority check."
)


def parse_failures(result: ScanResult) -> list[tuple[str, str]]:
    """Supported files that could not be analysed, as ``(path, error)``."""
    return [(rel, err) for rel, err in result.analysis_errors if rel != REPOSITORY_ANALYSIS_ERROR]


def repository_analysis_failed(result: ScanResult) -> bool:
    """True when the cross-file (repository-level) analysis pass failed."""
    return any(rel == REPOSITORY_ANALYSIS_ERROR for rel, _ in result.analysis_errors)


def analysis_incomplete_statement(result: ScanResult) -> str | None:
    """One sentence stating what was not analysed, or None when nothing failed."""
    failures = parse_failures(result)
    parts: list[str] = []
    if failures:
        parts.append(
            f"{len(failures)} supported file(s) could not be parsed and were NOT analysed; "
            "anything in them is unknown"
        )
    if repository_analysis_failed(result):
        parts.append("repository-level (cross-file) analysis failed; transitive findings are unknown")
    if not parts:
        return None
    return "ANALYSIS INCOMPLETE: " + "; ".join(parts) + "."


def verified_statement(result: ScanResult) -> str:
    """The "what this scan verified" sentence, qualified when files failed to parse."""
    failures = parse_failures(result)
    if not failures:
        return _VERIFIED_COMPLETE
    return (
        "supported source files that parsed were analysed for agent-reachable "
        "consequential actions without a dominating authority check; "
        f"{len(failures)} supported file(s) could not be parsed and were not analysed."
    )


def clean_scan_limitations(result: ScanResult) -> str:
    """``CLEAN_SCAN_LIMITATIONS`` with the verified sentence qualified for this result."""
    return CLEAN_SCAN_LIMITATIONS.replace(_VERIFIED_COMPLETE, verified_statement(result), 1)


def transitive_disclosure_line(result: ScanResult) -> str | None:
    """Render the repository-analysis disclosure line for the clean-scan
    output (Task 5-A1).

    Returns ``None`` when the repository-level augmentation pass did NOT
    run (i.e. ``repository_analysis_enabled=False``). In that case the
    reporters skip the disclosure line entirely, preserving the
    pre-5-A1 output shape for backwards compat with users who pass
    ``--no-repository-analysis`` and parse the output.

    When the layer DID run, the line discloses:
      * how many transitively-reachable sinks it caught (sinks the
        per-file scan missed because the enclosing helper isn't
        @tool-decorated, but the repo layer proved reachable from an
        agent entrypoint) — ``transitive_followed_count``.
      * how many call sites out of agent entrypoints could NOT be
        resolved (dynamic dispatch, external modules) —
        ``transitive_unfollowed_count``. Sinks reached only through
        these calls are NOT in the findings list; the disclosure tells
        the user these unfollowable calls exist so they can audit them.

    The wording is observational, not absolute. RULE 7 (no overstatement
    of safety) applies: we never claim "no transitive sinks exist",
    only "0 transitively-reachable sinks were identified".
    """
    if not getattr(result, "repository_analysis_enabled", False):
        # Layer disabled — return None so reporters can skip the line
        # and preserve the pre-5-A1 output shape (verification step 5:
        # ``--no-repository-analysis`` produces the OLD output).
        return None
    followed = getattr(result, "transitive_followed_count", 0)
    unfollowed = getattr(result, "transitive_unfollowed_count", 0)
    # Pluralisation
    sink_word = "sink" if followed == 1 else "sinks"
    call_word = "call" if unfollowed == 1 else "calls"
    line = (
        f"Repository analysis: {followed} transitively-reachable {sink_word} "
        f"caught (would have been missed by per-file scan); "
        f"{unfollowed} unresolved agent-entrypoint {call_word} not followed "
        f"(dynamic dispatch / external modules)."
    )
    # Phase 3.3 (D10): default-exclude disclosure. Files excluded by
    # default patterns (venv, build, tests/fixtures, test files) are
    # silent. This count must be disclosed so the user knows files
    # were excluded.
    excluded = getattr(result, "default_excluded_count", 0)
    if excluded > 0:
        file_word = "file" if excluded == 1 else "files"
        line += f" {excluded} {file_word} excluded by default patterns (venv/build/test fixtures)."
    # Phase 3.2 (A3): analysis-coverage count pair — both sides observed.
    followed = getattr(result, "local_calls_followed", 0)
    unfollowed_local = getattr(result, "local_calls_unfollowed", 0)
    if followed > 0 or unfollowed_local > 0:
        line += f" Local call analysis: {followed} followed, {unfollowed_local} unfollowed."
    return line


def default_exclude_disclosure_line(result: ScanResult) -> str | None:
    """Render the default-exclude disclosure line (Phase 3.3 / D10).

    Returns None when no files were excluded by default patterns.
    Otherwise returns a line disclosing the count.

    This is SEPARATE from transitive_disclosure_line because the
    default-exclude count applies to ALL directory scans regardless
    of whether the repository layer is enabled.
    """
    excluded = getattr(result, "default_excluded_count", 0)
    if excluded == 0:
        return None
    file_word = "file" if excluded == 1 else "files"
    return (
        f"Default-exclude: {excluded} {file_word} excluded by default "
        f"patterns (venv/build/test fixtures/tests). Use --include to scan them."
    )


def _extract_method_name(call_text: str) -> str:
    """Extract the final method name from a call text.

    For chained calls, this returns the method actually being invoked
    (the one whose arguments are in the outermost parentheses), not an
    intermediate accessor.

    Examples:
        "g.get_repo(repo).create_file(...)"  -> "create_file"
        "smtp.sendmail(sender, recipients, body)" -> "sendmail"
        "requests.put(url, json=payload)"    -> "put"
        "WebClient('token').chat_postMessage(...)" -> "chat_postMessage"
        "subprocess.run(['kubectl', 'apply'])" -> "run"

    The algorithm finds the outermost opening paren (the last ``(`` at
    depth 0) and takes the last ``.``-separated segment before it. This
    correctly handles nested parens in chained accessor calls.
    """
    if not call_text:
        return ""
    # Find the outermost opening paren — the last ( at depth 0.
    depth = 0
    outer_paren_idx = -1
    for i, ch in enumerate(call_text):
        if ch == "(":
            if depth == 0:
                outer_paren_idx = i  # keep updating; we want the LAST at depth 0
            depth += 1
        elif ch == ")":
            depth -= 1
    if outer_paren_idx == -1:
        return call_text.strip()
    before = call_text[:outer_paren_idx]
    if "." in before:
        return before.rsplit(".", 1)[-1].strip()
    return before.strip()
