"""Scan engine — orchestrates AST parsing, sink detection, reachability, and guard checks."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from actenon_scan.baseline import is_in_baseline
from actenon_scan.detectors.guards import check_guard, GuardCheckResult
from actenon_scan.detectors.exposure import (
    escalation_source_is_tool_handler,
    helper_param_escalates,
    path_confined_to_root,
    readonly_gate_dominates,
)
from actenon_scan.detectors.reachability import detect_reachability, ReachabilityResult
from actenon_scan.detectors.sinks import detect_sinks
from actenon_scan.capability import Capability, CapabilitySummary, guard_status_to_capability_state
from actenon_scan.rules.loader import Ruleset, load_rules
from actenon_scan.suppress import is_suppressed

if TYPE_CHECKING:
    from actenon_scan.cache import FileCache


@dataclass
class Finding:
    file: str
    line: int
    col: int
    rule_id: str
    category: str
    severity: str
    confidence: str
    description: str
    call_text: str
    remediation: str
    suppressed: bool = False
    suppression_reason: str = ""
    snippet_hash: str = ""
    tier: str = "production"
    # Why this function is agent-reachable. For Python findings, this is
    # populated by the brief/explain layer (e.g. "@tool", "@mcp.tool()").
    # For Go findings, it's populated by the Go detector (e.g.
    # "agent_framework_import", "tool_registration"). For TypeScript
    # findings, it's currently empty (the TS detector doesn't track this).
    # The pretty reporter uses this to show the ACTUAL reachability reason
    # instead of guessing from the file path.
    reachability_reason: str = ""

    @property
    def effective_severity(self) -> str:
        """Downgrade severity one notch if confidence is MEDIUM."""
        if self.confidence == "medium":
            return _downgrade_severity(self.severity)
        return self.severity


def _downgrade_severity(severity: str) -> str:
    mapping = {"high": "medium", "medium": "low", "low": "low"}
    return mapping.get(severity, severity)


SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    rules_used: Ruleset | None = None
    # Work Order 2, Phase 2: capability enumeration. Every consequential
    # sink that is agent-reachable is recorded as a Capability, including
    # those suppressed by guards (which become GUARD_FOUND). Findings
    # remain the subset requiring review.
    capabilities: list[Capability] = field(default_factory=list)
    # Per-file analysis errors caught by the defensive wrapper in scan_path.
    # Each entry is a (relative_path, error_message) tuple. A non-empty list
    # means part of the repo was skipped due to a detector crash, not
    # correctly suppressed. Tests in test_corpus.py and test_guards.py
    # assert on this; reporters in pretty.py and json_out.py render it.
    analysis_errors: list[tuple[str, str]] = field(default_factory=list)
    # Files recognised as source but with no analyser available (e.g. .ts
    # files when the [typescript] extra is not installed). Each entry is
    # (relative_path, language). A non-empty list means part of the repo
    # was never examined — reporting "No findings" in that case is a safety
    # defect because the user reads it as clean.
    unsupported_files: list[tuple[str, str]] = field(default_factory=list)
    # Task 5-A1: transitive-reachability disclosure counts, surfaced in the
    # clean-scan output (and JSON) so users know which agent-reachable call
    # sites the repository layer proved transitively reachable vs. could
    # not resolve. ``transitive_followed_count`` = number of NEW findings
    # the repo layer added (sinks in helpers the per-file scan missed
    # because the helper isn't directly @tool-decorated, but the repo
    # layer proved reachable from an agent entrypoint).
    # ``transitive_unfollowed_count`` = number of UNRESOLVED call sites
    # out of agent entrypoints (dynamic dispatch, external modules) —
    # sinks reached only through these are NOT in findings.
    # ``repository_analysis_enabled`` records whether the repo layer ran
    # at all (False when the user passed --no-repository-analysis, when
    # the target is a single file, or when the file list was empty).
    # Populated from RepositoryAnalysisResult in scan_path's repo block.
    transitive_followed_count: int = 0
    transitive_unfollowed_count: int = 0
    repository_analysis_enabled: bool = False
    # Phase 3.3 (D10): count of .py files excluded by DEFAULT patterns
    # (venv, build, tests/fixtures, test files). These excludes are
    # silent — the user sees "scanned N file(s)" without knowing
    # M files were excluded. This count must be disclosed in every
    # output path.
    default_excluded_count: int = 0
    # Phase 3.2: per-edge detail for unfollowed local calls. Each entry
    # is a LocalCallEdge dict with file, line, caller, callee_text,
    # callee_qname, certainty, reason. Surfaced in JSON/SARIF/markdown/HTML.
    local_call_edges: list[dict] = field(default_factory=list)
    # Phase 3.2 (A3): analysis-coverage count pair — both sides observed.
    # local_calls_followed = edges where callee was resolved (followed)
    # local_calls_unfollowed = edges where callee is local but unresolved
    local_calls_followed: int = 0
    local_calls_unfollowed: int = 0

    @property
    def finding_count(self) -> int:
        return len([f for f in self.findings if not f.suppressed])

    def has_findings_at_or_above(self, threshold: str) -> bool:
        threshold_level = SEVERITY_ORDER.get(threshold, 0)
        for f in self.findings:
            if f.suppressed:
                continue
            if SEVERITY_ORDER.get(f.effective_severity, 0) >= threshold_level:
                return True
        return False

    @property
    def capability_summary(self) -> CapabilitySummary:
        """Aggregated capability counts by state."""
        summary = CapabilitySummary()
        for cap in self.capabilities:
            summary.add(cap)
        return summary


def _assign_tier(filepath: str) -> str:
    """Assign a tier to a finding based on its file path.

    Returns "example" if the file is in a demo/examples/cookbook/samples/docs
    directory, "production" otherwise.
    """
    example_patterns = (
        "/examples/", "/example/",
        "/cookbook/", "/recipes/",
        "/samples/", "/sample/",
        "/docs/", "/doc/", "/documentation/",
        "/docs_src/", "/doc_src/",
        "/tutorials/", "/tutorial/",
        "/benchmarks/", "/benchmark/",
        "/demo/", "/demos/",
    )
    # Normalize path separators
    normalized = "/" + filepath.replace("\\", "/").lstrip("/")
    for pattern in example_patterns:
        if pattern in normalized:
            return "example"
    # Also check if the path STARTS with one of these (root-level)
    root_patterns = (
        "examples/", "example/", "cookbook/", "recipes/",
        "samples/", "sample/", "docs/", "doc/",
        "tutorials/", "tutorial/", "benchmarks/", "benchmark/",
        "demo/", "demos/",
    )
    for pattern in root_patterns:
        if normalized.lstrip("/").startswith(pattern):
            return "example"
    return "production"


def _reachability_markers(reachability_cfg: dict) -> frozenset[str]:
    """Every token that could make ANY sink in a file agent-reachable.

    Derived from the same rule config `detect_reachability` consults, never
    hand-written — a hand-written list would silently drift from the detector
    and turn a sound skip into a false negative.

    A file containing none of these tokens cannot produce a reachable sink:
    every HIGH path needs a tool decorator, tool wrapper, tool base class,
    tool method or tools=[...] parameter, and every MEDIUM path needs an
    agent-framework import. So the whole rule pass can be skipped for it.
    This follows from the reachability model, not from a substring guess.
    """
    markers: set[str] = set()
    for key in (
        "tool_decorators",
        "resource_boundary_decorators",
        "tool_wrappers",
        "tool_base_classes",
        "tool_methods",
        "tool_list_params",
        "agent_framework_imports",
    ):
        # Task 4c: resource_boundary_decorators are only markers when the
        # signal is enabled (--resource-boundary). When disabled (default),
        # they are not markers — a file with only route decorators and no
        # agent framework cannot produce a finding.
        if key == "resource_boundary_decorators":
            if not reachability_cfg.get("resource_boundary_enabled", False):
                continue
        for item in reachability_cfg.get(key) or []:
            if isinstance(item, str):
                # Match on the final attribute so "langchain.tools.tool"
                # is caught by the token "tool" appearing in source.
                markers.add(item.split(".")[-1])
    return frozenset(m for m in markers if m)


def _build_parent_map_for_engine(tree: ast.AST) -> dict[int, ast.AST]:
    """Build a map from node id() to parent node."""
    parent_map: dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[id(child)] = parent
    return parent_map


def _find_call_at_line(tree: ast.Module, line: int) -> ast.Call | None:
    """Find the ast.Call node at the given line number."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and hasattr(node, "lineno") and node.lineno == line:
            return node
    return None


def _sink_call(tree: ast.Module, sf) -> ast.Call | None:
    """The sink's own call: `open(p, "w").write(x)` holds two on one line."""
    from actenon_scan.detectors.sinks import _call_to_text

    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and node.lineno == sf.line and node.col_offset == sf.col
                and _call_to_text(node) == sf.call_text):
            return node
    return None


def _is_in_finally_cleanup(tree: ast.Module, sink_line: int, source: str) -> bool:
    """Check if a sink is inside a `finally` block AND the enclosing function
    creates a temp file (tempfile.mkstemp, NamedTemporaryFile, etc.).

    This suppresses false positives from temp-file cleanup:
      fd, path = tempfile.mkstemp(...)
      script = Path(path)
      try:
          script.write_text(source)
          ...
      finally:
          script.unlink(missing_ok=True)  # ← this is cleanup, not a consequential action

    Only suppresses if:
    1. The sink is inside a `finally` block
    2. The enclosing function contains a tempfile call
    3. The sink is a file deletion (unlink, rmtree, remove, rmdir)
    """
    # Check if the sink is inside a finally block
    in_finally = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            if node.finalbody:
                for finally_node in node.finalbody:
                    if hasattr(finally_node, "lineno") and hasattr(finally_node, "end_lineno"):
                        if finally_node.lineno <= sink_line <= getattr(finally_node, "end_lineno", sink_line):
                            in_finally = True
                            break

    if not in_finally:
        return False

    # Check if the source contains tempfile creation
    tempfile_indicators = [
        "tempfile.", "mkstemp", "mkdtemp", "NamedTemporaryFile",
        "TemporaryDirectory", "tempfile.mkstemp", "tempfile.mkdtemp",
    ]
    has_tempfile = any(ind in source for ind in tempfile_indicators)

    return has_tempfile


def _find_declarative_guarded_classes(
    tree: ast.Module, reachability_cfg: dict
) -> set[str]:
    """Find class names that carry a declarative authorization guard.

    A class is guarded when any of:
    - It assigns a listed class_attributes name at class body level to a truthy
      literal (requires_auth = True)
    - It carries a listed decorator on the class
    - It is instantiated with a listed constructor_params keyword argument

    Inheritance: if a class subclasses a guarded class (in the same file), it
    inherits the guard.
    """
    decl_cfg = reachability_cfg.get("declarative_guards", {})
    class_attrs = set(decl_cfg.get("class_attributes", []))
    decorators = set(decl_cfg.get("decorators", []))
    constructor_params = set(decl_cfg.get("constructor_params", []))

    guarded_classes: set[str] = set()

    # Pass 1: detect direct guards on class definitions
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue

        # Check class attributes (requires_auth = True)
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id in class_attrs:
                        # Check if value is truthy
                        if isinstance(stmt.value, ast.Constant) and stmt.value.value:
                            guarded_classes.add(node.name)
                        elif isinstance(stmt.value, ast.Name) and stmt.value.id == "True":
                            guarded_classes.add(node.name)

            # Check annotated assignments (requires_auth: bool = True)
            if isinstance(stmt, ast.AnnAssign):
                if isinstance(stmt.target, ast.Name) and stmt.target.id in class_attrs:
                    if stmt.value and isinstance(stmt.value, ast.Constant) and stmt.value.value:
                        guarded_classes.add(node.name)

        # Check class decorators
        for decorator in node.decorator_list:
            decorator_name = _get_decorator_name_for_guards(decorator)
            if decorator_name in decorators:
                guarded_classes.add(node.name)

    # Pass 2: detect constructor params (AuthPlugin(permissions=[...]))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for kw in node.keywords:
            if kw.arg in constructor_params:
                # The class being instantiated might be guarded
                name = _callee_name(node.func)
                if name:
                    guarded_classes.add(name)

    # Pass 3: inheritance — subclasses of guarded classes inherit the guard
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for base in node.bases:
                base_name = _get_base_name_for_guards(base)
                if base_name in guarded_classes and node.name not in guarded_classes:
                    guarded_classes.add(node.name)
                    changed = True

    return guarded_classes


def _get_decorator_name_for_guards(node: ast.expr) -> str:
    """Get the name of a decorator."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _get_decorator_name_for_guards(node.func)
    return ""


def _callee_name(func: ast.expr) -> str | None:
    """Get the name of a call target, handling Name, Attribute, and Call.

    ast.Name has .id, NOT .name. Only ClassDef/FunctionDef have .name.
    This helper prevents the AttributeError that crashed v0.2.2 on any
    plain constructor call like Tool(dependencies=[...]).
    """
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Call):
        return _callee_name(func.func)  # chained: Foo()(...)
    return None


def _get_base_name_for_guards(node: ast.expr) -> str:
    """Get the name of a base class."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_in_declarative_guarded_class(
    tree: ast.Module,
    sink_line: int,
    guarded_classes: set[str],
    parent_map: dict[int, ast.AST],
    reachability_cfg: dict | None = None,
) -> str | None:
    """Check if the sink at sink_line is inside a method of a guarded class,
    or inside a function with a declarative guard decorator.

    Returns the guard reason (e.g., "requires_auth") if suppressed, None otherwise.
    """
    default_guard_decorators = {
        "requires_auth", "require_auth", "requires_permission",
        "require_permission", "authenticated", "login_required",
        "permission_required", "requires_approval", "requires_confirmation",
        "human_in_the_loop", "authorize", "authorized",
    }
    if reachability_cfg:
        cfg_decs = reachability_cfg.get("declarative_guards", {}).get("decorators", ())
        if cfg_decs:
            default_guard_decorators = default_guard_decorators | set(cfg_decs)

    # Find the node at sink_line
    sink_node = None
    for node in ast.walk(tree):
        if hasattr(node, "lineno") and node.lineno == sink_line:
            if isinstance(node, ast.Call):
                sink_node = node
                break

    if sink_node is None:
        return None

    # Walk up the parent chain
    current = parent_map.get(id(sink_node))
    while current is not None:
        # Check if we're in a function with a declarative guard decorator
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in current.decorator_list:
                decorator_name = _get_decorator_name_for_guards(decorator)
                if decorator_name in default_guard_decorators:
                    return f"decorator:{decorator_name}"

        # Check if we're in a guarded class
        if isinstance(current, ast.ClassDef):
            for decorator in current.decorator_list:
                decorator_name = _get_decorator_name_for_guards(decorator)
                if decorator_name in default_guard_decorators:
                    return f"class_decorator:{decorator_name}"
            if current.name in guarded_classes:
                for stmt in current.body:
                    if isinstance(stmt, ast.Assign):
                        for target in stmt.targets:
                            if isinstance(target, ast.Name):
                                return target.id
                return "declarative_guard"
            for base in current.bases:
                base_name = _get_base_name_for_guards(base)
                if base_name in guarded_classes:
                    return f"inherited:{base_name}"
        current = parent_map.get(id(current))

    return None


def _caller_call_has_authorizing_guard(
    tree: ast.Module,
    call_node: ast.Call,
    guard_patterns: list[str],
) -> GuardCheckResult:
    """Check if ``call_node`` is dominated by an action-authorizing guard in its caller.

    Authentication-only (``authenticate``, ``login_required``), validation
    (``validate_*``), sanitization, and rate-limit guards NEVER satisfy
    caller-side action authorization across helper boundaries.
    """
    res = check_guard(tree, call_node.lineno, guard_patterns, sink_node=call_node)
    if not res.guarded:
        return GuardCheckResult(guarded=False)

    from actenon_scan.detectors.guards import (
        _build_parent_map as _guard_parent_map,
        _dominates,
        _find_enclosing_function as _guard_enclosing_fn,
        _get_call_name,
        _has_decorator_approval_flag,
        _has_guard_decorator,
        _is_guard_client_constructor,
        _matches_guard,
        _protected_callback_guard,
    )
    from actenon_scan.repository.guard_semantics import GuardKind, classify_guard_name

    non_authorizing = {
        GuardKind.AUTHENTICATION,
        GuardKind.VALIDATION,
        GuardKind.SANITIZATION,
        GuardKind.RATE_LIMIT,
    }

    func_node = _guard_enclosing_fn(tree, call_node.lineno)
    if func_node is None:
        return GuardCheckResult(guarded=False)

    if _has_decorator_approval_flag(func_node):
        return res
    if _protected_callback_guard(tree, func_node, call_node.lineno, guard_patterns):
        return res
    if _has_guard_decorator(func_node, guard_patterns):
        for dec in func_node.decorator_list:
            dec_name = _get_decorator_name_for_guards(dec)
            if dec_name and _matches_guard(dec_name, guard_patterns):
                if classify_guard_name(dec_name).kind not in non_authorizing:
                    return res

    pmap = _guard_parent_map(func_node)
    for child in ast.walk(func_node):
        if isinstance(child, ast.Call) and hasattr(child, "lineno") and child.lineno < call_node.lineno:
            cname = _get_call_name(child.func)
            if not cname or _is_guard_client_constructor(cname):
                continue
            if _matches_guard(cname, guard_patterns):
                if _dominates(child, call_node.lineno, pmap, func_node):
                    if classify_guard_name(cname).kind not in non_authorizing:
                        return res

    return GuardCheckResult(guarded=False)


def _check_same_file_caller_guard_dominance(
    tree: ast.Module,
    target_func: ast.FunctionDef | ast.AsyncFunctionDef,
    reachability_cfg: dict,
    guard_patterns: list[str],
    self_package: str | None = None,
) -> GuardCheckResult:
    """Verify whether EVERY path from any same-file entrypoint to ``target_func``
    is dominated by an action-authorizing guard at the caller call site.
    """
    from collections import deque

    # Map functions by (class_name_or_None, func_name, lineno)
    func_defs: dict[tuple[str | None, str, int], ast.FunctionDef | ast.AsyncFunctionDef] = {}
    by_cls_and_name: dict[tuple[str | None, str], list[tuple[str | None, str, int]]] = {}

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            key = (None, stmt.name, stmt.lineno)
            func_defs[key] = stmt
            by_cls_and_name.setdefault((None, stmt.name), []).append(key)
        elif isinstance(stmt, ast.ClassDef):
            for m in stmt.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    key = (stmt.name, m.name, m.lineno)
                    func_defs[key] = m
                    by_cls_and_name.setdefault((stmt.name, m.name), []).append(key)

    target_key: tuple[str | None, str, int] | None = None
    for k, fn in func_defs.items():
        if fn is target_func or (fn.lineno == target_func.lineno and fn.name == target_func.name):
            target_key = k
            break
    if target_key is None:
        return GuardCheckResult(guarded=False)

    direct_entrypoints: set[tuple[str | None, str, int]] = set()
    for k, fn in func_defs.items():
        r = detect_reachability(tree, fn.lineno, reachability_cfg, self_package=self_package)
        if r.confidence != "none":
            direct_entrypoints.add(k)

    if not direct_entrypoints or target_key in direct_entrypoints:
        return GuardCheckResult(guarded=False)

    def _iter_own_calls(fn_node: ast.AST):
        stack = list(ast.iter_child_nodes(fn_node))
        while stack:
            cur = stack.pop()
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, ast.Call):
                yield cur
            stack.extend(ast.iter_child_nodes(cur))

    # Build edges: caller_key -> callee_key -> list[ast.Call]
    edges: dict[tuple[str | None, str, int], dict[tuple[str | None, str, int], list[ast.Call]]] = {}
    for caller_key, fn_node in func_defs.items():
        cls_name = caller_key[0]
        for call in _iter_own_calls(fn_node):
            callee_candidates: list[tuple[str | None, str, int]] = []
            if isinstance(call.func, ast.Name):
                callee_candidates = by_cls_and_name.get((None, call.func.id), [])
            elif (
                isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id in ("self", "cls")
                and cls_name is not None
            ):
                callee_candidates = by_cls_and_name.get((cls_name, call.func.attr), [])
            for ck in callee_candidates:
                if ck != caller_key:
                    edges.setdefault(caller_key, {}).setdefault(ck, []).append(call)

    # Verify target_key is reachable in the full graph
    reachable_any: set[tuple[str | None, str, int]] = set(direct_entrypoints)
    q_all = deque(direct_entrypoints)
    while q_all:
        u = q_all.popleft()
        for v in edges.get(u, ()):
            if v not in reachable_any:
                reachable_any.add(v)
                q_all.append(v)
    if target_key not in reachable_any:
        return GuardCheckResult(guarded=False)

    # Traverse ONLY unguarded edges from direct_entrypoints.
    # If target_key is unreachable via unguarded edges, every path is guarded!
    reachable_unguarded: set[tuple[str | None, str, int]] = set(direct_entrypoints)
    q_ung = deque(direct_entrypoints)
    guard_messages: list[str] = []
    while q_ung:
        u = q_ung.popleft()
        for v, call_list in edges.get(u, {}).items():
            all_calls_guarded = bool(call_list)
            edge_msg = ""
            for c in call_list:
                gres = _caller_call_has_authorizing_guard(tree, c, guard_patterns)
                if not gres.guarded:
                    all_calls_guarded = False
                    break
                if not edge_msg:
                    edge_msg = gres.message
            if all_calls_guarded:
                guard_messages.append(f"{u[1]}->{v[1]} ({edge_msg})")
                continue
            if v not in reachable_unguarded:
                reachable_unguarded.add(v)
                q_ung.append(v)

    if target_key not in reachable_unguarded:
        detail = guard_messages[0] if guard_messages else "caller call site"
        return GuardCheckResult(
            guarded=True,
            message=f"caller guard dominates helper invocation: {detail}",
        )
    return GuardCheckResult(guarded=False)


def _detect_self_package(target: Path) -> str | None:
    """Auto-detect the package name of the repo being scanned.

    Looks for pyproject.toml at the target root and extracts the package name.
    This is used for self-scan suppression: when scanning a framework's own
    repo (e.g., crewAI), the agent_framework_import signal is suppressed for
    that package so internal functions don't get false-positive reachability.
    """
    try:
        import tomllib
    except ImportError:
        try:
            import tomli as tomllib  # type: ignore
        except ImportError:
            return None

    # Look for pyproject.toml at the target root (or parent dirs)
    search_dir = target if target.is_dir() else target.parent
    for _ in range(3):  # check up to 3 levels up
        pyproject = search_dir / "pyproject.toml"
        if pyproject.exists():
            try:
                with open(pyproject, "rb") as f:
                    data = tomllib.load(f)
                name = data.get("project", {}).get("name", "")
                if name:
                    # Normalize: "actenon-scan" → "actenon_scan"
                    return name.replace("-", "_")
            except Exception:
                pass
            break
        if search_dir.parent == search_dir:
            break
        search_dir = search_dir.parent
    return None



# Automatic parallelism thresholds.
#
# Measured, 10-core Apple Silicon, best of 3 (see tests/benchmark/perf-fixture.json):
#   files    serial   j2     j4     j8     j10    best
#      65      81ms   84     84     84     85     serial
#     121     670ms  689    682    683    685     serial
#     133     501ms  503    501    501    501     tie
#     277    1159ms  872    596    521    492     j10  (2.36x)
#     586     619ms  445    333    298    288     j10  (2.15x)
#    1954    2026ms 1247    867    747    737     j10  (2.75x)
#
# Measured, low-core container (reported, NOT reproducible on the 10-core host):
#   langchain      serial 5206ms   j4 5710ms   parallel 10% WORSE
#   crewai         serial 5680ms   j4 6086ms   parallel  7% WORSE
#   openai-agents  serial 5682ms   j4 6251ms   parallel 10% WORSE
#
# Those low-core repos are all far above any file-count floor, so file count
# cannot be the discriminator — CORE COUNT is. Parallelism needs spare cores:
# with as many workers as cores there is nothing left for the parent process,
# and per-worker interpreter start plus rule loading is never amortised.
#
# The gate is therefore conservative. Parallel wins at 10 cores and loses at
# <=4; the 5-7 range is UNMEASURED, so it defaults to serial. Ambiguity
# resolves to the safe side, and the safe side is the mode that is never
# slower. An explicit --jobs N always overrides this.
MIN_CORES_FOR_AUTO_PARALLEL = 8
MIN_FILES_FOR_AUTO_PARALLEL = 250


def auto_jobs(file_count: int, cpu_count: int | None = None) -> int:
    """How many processes to use when the user did not say.

    Returns 1 (serial) unless the machine has enough cores AND the repo has
    enough files for parallelism to pay for itself. Never returns more than
    cpu_count - 1, so the parent is not competing with its own workers.
    """
    import os as _os

    cores = cpu_count if cpu_count is not None else (_os.cpu_count() or 1)
    if cores < MIN_CORES_FOR_AUTO_PARALLEL:
        return 1
    if file_count < MIN_FILES_FOR_AUTO_PARALLEL:
        return 1
    return max(1, cores - 1)


def _scan_shard(args: tuple) -> "ScanResult":
    """Worker: scan one shard of the file list in a subprocess.

    Reuses scan_path's explicit_files path verbatim rather than
    reimplementing the per-file loop, so the parallel and serial paths
    cannot drift apart in behaviour. The explicit_files path already skips
    the TypeScript and unsupported-file passes, so shards do no ancillary
    work and the parent does it exactly once.
    """
    # Unpack with cache_dir / flags for backwards compatibility: older payloads
    # (e.g. cached pickled args) may not include them.
    resource_boundary = None
    include_fixtures = False
    if len(args) == 7:
        target, shard, config, exclude_globs, self_package, suppressions, baseline = args
        cache_dir = None
    elif len(args) == 8:
        target, shard, config, exclude_globs, self_package, suppressions, baseline, cache_dir = args
    else:
        (
            target, shard, config, exclude_globs, self_package, suppressions,
            baseline, cache_dir, resource_boundary, include_fixtures,
        ) = args
    cache = None
    if cache_dir is not None:
        from actenon_scan.cache import FileCache
        cache = FileCache(cache_dir)
    # Task 5-A1: repository analysis is DISABLED on shards. Each shard
    # only sees its own subset of files, so running the repo layer per
    # shard would (a) fragment the call graph (cross-shard transitive
    # calls would be missed), and (b) break the parallel≡serial
    # equivalence test (test_engine_parallel.py) because serial runs
    # the repo layer once on ALL files while parallel would run it N
    # times on disjoint subsets. The repo layer is run once in the parent
    # on the complete file set — see scan_path_parallel.
    return scan_path(
        target,
        config=config,
        exclude_globs=exclude_globs,
        self_package=self_package,
        suppressions=suppressions,
        baseline_findings=baseline,
        explicit_files=shard,
        cache=cache,
        repository_analysis=False,
        resource_boundary=resource_boundary,
        include_fixtures=include_fixtures,
    )


def _append_ts_results(
    ts_findings: list["TSFindingWithFile"],
    findings: list[Finding],
    capabilities: list[Capability],
    suppressions: set | None,
    baseline_findings: dict[str, set[str]] | None,
    on_finding: "Callable[[Finding], None] | None" = None,
) -> None:
    """Append TypeScript capabilities and findings with full suppression/baseline parity."""
    for tf in ts_findings:
        cap_state = guard_status_to_capability_state(tf.guard_status, True)
        tier = _assign_tier(tf.file)
        capabilities.append(Capability(
            file=tf.file,
            line=tf.line,
            col=tf.col,
            rule_id=tf.rule_id,
            category=tf.category,
            severity=tf.severity,
            call_text=tf.call_text,
            state=cap_state,
            guard_status=tf.guard_status,
            guard_message=tf.guard_message,
            confidence=tf.confidence,
            reachability_reason=tf.reachability_reason,
            reachability_source="handler",
            tier=tier,
            language="typescript",
            snippet_hash=tf.snippet_hash,
        ))
        if tf.guard_status == "guarded":
            continue
        finding = Finding(
            file=tf.file,
            line=tf.line,
            col=tf.col,
            rule_id=tf.rule_id,
            category=tf.category,
            severity=tf.severity,
            confidence=tf.confidence,
            description=tf.description,
            call_text=tf.call_text,
            remediation=_remediation_hint(tf.category),
            snippet_hash=tf.snippet_hash,
            tier=tier,
            reachability_reason=tf.reachability_reason,
        )
        if is_suppressed(suppressions, tf.file, tf.rule_id, tf.line):
            finding.suppressed = True
            finding.suppression_reason = "inline_suppression"
        if is_in_baseline(baseline_findings, tf.file, tf.rule_id, tf.snippet_hash):
            finding.suppressed = True
            if not finding.suppression_reason:
                finding.suppression_reason = "baseline"
        findings.append(finding)
        if on_finding is not None and not finding.suppressed:
            on_finding(finding)


def _scan_go_files(
    target: Path,
    include_globs: list[str] | None,
    exclude_globs: list[str] | None,
    explicit_files: list[Path] | None = None,
    guard_patterns: list[str] | None = None,
) -> tuple[list[tuple[object, str]], int, list[tuple[str, str]], list[Path]]:
    """Scan Go files if the [go] extra is installed.

    Returns ``(findings_with_hash, files_scanned_count, errors, files_list)``.
    """
    import os as _os
    from actenon_scan.detectors.go import is_go_extra_available, scan_go_file

    if not is_go_extra_available():
        return ([], 0, [], [])

    if explicit_files is not None:
        go_files = [
            f for f in explicit_files
            if f.suffix.lower() == ".go" and f.exists() and not f.name.endswith("_test.go")
        ]
    elif target.is_file():
        if target.suffix.lower() == ".go" and not target.name.endswith("_test.go"):
            go_files = [target]
        else:
            go_files = []
    else:
        default_dir_excludes = [
            ".git/**", ".hg/**", ".svn/**",
            ".venv/**", "venv/**", "env/**", ".env/**",
            "node_modules/**", "vendor/**", "bower_components/**",
            "__pycache__/**", "build/**", "dist/**", "target/**",
            ".eggs/**", "*.egg-info/**", ".mypy_cache/**", ".ruff_cache/**",
        ]
        exclude = list(exclude_globs or [])
        exclude.extend(default_dir_excludes)
        pruned_dirs = {
            ".git", ".hg", ".svn", ".venv", "venv", "env", ".env",
            "node_modules", "vendor", "bower_components", "__pycache__",
            "build", "dist", "target", ".eggs", ".mypy_cache", ".ruff_cache",
            ".tox", ".cache", ".pytest_cache",
        }
        go_files = []
        for root, dirs, fnames in _os.walk(target):
            dirs[:] = [d for d in dirs if d not in pruned_dirs]
            for fname in fnames:
                if not fname.endswith(".go"):
                    continue
                if fname.endswith("_test.go") and not any(
                    "test" in (g or "").lower() for g in (include_globs or [])
                ):
                    continue
                filepath = Path(root) / fname
                rel = str(filepath.relative_to(target))
                if any(_glob_match(rel, pat) for pat in exclude):
                    continue
                if include_globs and not any(_glob_match(rel, pat) for pat in include_globs):
                    continue
                go_files.append(filepath)

    findings_with_hash: list[tuple[object, str]] = []
    go_errors: list[tuple[str, str]] = []
    go_scanned = 0
    for go_file in go_files:
        try:
            go_source = go_file.read_bytes()
            go_text = go_source.decode("utf-8", errors="replace")
            rel = str(go_file.relative_to(target)) if target.is_dir() else go_file.name
            go_findings = scan_go_file(
                rel, go_source, guard_patterns=guard_patterns, package_dir=go_file.parent
            )
            for gf in go_findings:
                shash = _compute_snippet_hash(go_text, gf.line)
                findings_with_hash.append((gf, shash))
            go_scanned += 1
        except Exception as exc:
            rel = str(go_file.relative_to(target)) if target.is_dir() else go_file.name
            go_errors.append((rel, f"{type(exc).__name__}: {exc}"))

    return (findings_with_hash, go_scanned, go_errors, list(go_files))


def _append_go_results(
    go_findings_with_hash: list[tuple[object, str]],
    findings: list[Finding],
    capabilities: list[Capability],
    suppressions: set | None,
    baseline_findings: dict[str, set[str]] | None,
    on_finding: "Callable[[Finding], None] | None" = None,
) -> None:
    """Append Go capabilities and findings with full suppression/baseline parity."""
    for gf_obj, shash in go_findings_with_hash:
        gf = gf_obj  # type: ignore[assignment]
        cap_state = guard_status_to_capability_state(gf.guard_status, True)
        reach_source = "handler" if "tool_registration" in (gf.reachability_reason or "") else "import"
        tier = _assign_tier(gf.file)
        capabilities.append(Capability(
            file=gf.file,
            line=gf.line,
            col=gf.col,
            rule_id=gf.rule_id,
            category=gf.category,
            severity=gf.severity,
            call_text=gf.call_text,
            state=cap_state,
            guard_status=gf.guard_status,
            guard_message=gf.guard_message,
            confidence=gf.confidence,
            reachability_reason=gf.reachability_reason,
            reachability_source=reach_source,
            tier=tier,
            language="go",
            snippet_hash=shash,
        ))
        if gf.guard_status == "guarded":
            continue
        finding = Finding(
            file=gf.file,
            line=gf.line,
            col=gf.col,
            rule_id=gf.rule_id,
            category=gf.category,
            severity=gf.severity,
            confidence=gf.confidence,
            description=gf.description,
            call_text=gf.call_text,
            remediation=_remediation_hint(gf.category),
            snippet_hash=shash,
            tier=tier,
            reachability_reason=gf.reachability_reason,
        )
        if is_suppressed(suppressions, gf.file, gf.rule_id, gf.line):
            finding.suppressed = True
            finding.suppression_reason = "inline_suppression"
        if is_in_baseline(baseline_findings, gf.file, gf.rule_id, shash):
            finding.suppressed = True
            if not finding.suppression_reason:
                finding.suppression_reason = "baseline"
        findings.append(finding)
        if on_finding is not None and not finding.suppressed:
            on_finding(finding)


def _finalize_transitive_finding(
    nf: Finding,
    target: Path,
    source_cache: dict[str, str],
    suppressions: set | None,
    baseline_findings: dict[str, set[str]] | None,
) -> None:
    """Populate snippet_hash, tier, inline suppression, and baseline state on a transitive finding."""
    nf.tier = _assign_tier(nf.file)
    if not nf.snippet_hash:
        src = source_cache.get(nf.file)
        if src is None:
            fpath = (target / nf.file) if target.is_dir() else target
            try:
                src = fpath.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                src = ""
            source_cache[nf.file] = src
        if src:
            nf.snippet_hash = _compute_snippet_hash(src, nf.line)
    if is_suppressed(suppressions, nf.file, nf.rule_id, nf.line):
        nf.suppressed = True
        nf.suppression_reason = "inline_suppression"
    if is_in_baseline(baseline_findings, nf.file, nf.rule_id, nf.snippet_hash):
        nf.suppressed = True
        if not nf.suppression_reason:
            nf.suppression_reason = "baseline"


def _run_repository_augmentation(
    target: Path,
    rules: Ruleset,
    py_files: list[Path],
    ts_files_scanned: list[Path],
    go_files_scanned: list[Path],
    findings: list[Finding],
    capabilities: list[Capability],
    analysis_errors: list[tuple[str, str]],
    suppressions: set | None,
    baseline_findings: dict[str, set[str]] | None,
    on_finding: "Callable[[Finding], None] | None" = None,
) -> tuple[int, int, bool, list[dict], int, int]:
    """Run Python and cross-language (TS/Go) repository reachability augmentation.

    Shared by both ``scan_path`` and ``scan_path_parallel`` so parallel scans
    preserve 100% transitive reachability and capability parity with serial scans.
    """
    transitive_followed_count = 0
    transitive_unfollowed_count = 0
    repository_analysis_enabled = False
    local_call_edges: list[dict] = []
    local_calls_followed = 0
    local_calls_unfollowed = 0
    source_cache: dict[str, str] = {}

    if target.is_dir() and py_files:
        from actenon_scan.repository.engine_augment import (
            RepositoryAnalysisConfig,
            analyze_repository,
        )
        repo_cfg = RepositoryAnalysisConfig(
            enabled=True,
            emit_heuristic_new_findings=False,
            max_depth=32,
            max_iterations=16,
        )
        repo_kwargs: dict = dict(
            findings=findings,
            capabilities=capabilities,
            reachability_cfg=rules.reachability,
            config=repo_cfg,
            rules_sinks=rules.sinks,
            files=py_files,
        )
        try:
            repo_result = analyze_repository(target, guard_patterns=rules.guard_patterns, **repo_kwargs)
        except TypeError:
            repo_result = analyze_repository(target, **repo_kwargs)

        for finding_idx, path, _certainty in repo_result.augmented_findings:
            if finding_idx < len(findings):
                f = findings[finding_idx]
                chain = path.chain_text()
                if chain and chain not in f.reachability_reason:
                    suffix = (
                        f" [transitive path: {chain}]"
                        if f.reachability_reason
                        else f"transitive path: {chain}"
                    )
                    f.reachability_reason = f.reachability_reason + suffix

        for extra_cap in getattr(repo_result, "new_capabilities", ()):
            capabilities.append(extra_cap)

        for nf in repo_result.new_findings:
            _finalize_transitive_finding(nf, target, source_cache, suppressions, baseline_findings)
            findings.append(nf)
            guard_status = "weak" if nf.rule_id.endswith("-WEAK") else (
                "unbound" if nf.rule_id.endswith("-UNBOUND") else ""
            )
            capabilities.append(Capability(
                file=nf.file,
                line=nf.line,
                col=nf.col,
                rule_id=nf.rule_id,
                category=nf.category,
                severity=nf.severity,
                call_text=nf.call_text,
                state=guard_status_to_capability_state(guard_status, True),
                guard_status=guard_status,
                guard_message="",
                confidence=nf.confidence,
                reachability_reason=nf.reachability_reason,
                reachability_source="transitive",
                tier=nf.tier,
                language="python",
                snippet_hash=nf.snippet_hash,
            ))
            if on_finding is not None and not nf.suppressed:
                on_finding(nf)

        if repo_result.analysis_error:
            analysis_errors.append(("<repository-analysis>", repo_result.analysis_error))
        transitive_followed_count += repo_result.transitive_followed_count
        transitive_unfollowed_count += repo_result.transitive_unfollowed_count
        local_call_edges.extend(repo_result.local_call_edges)
        local_calls_followed += repo_result.local_calls_followed
        local_calls_unfollowed += repo_result.local_calls_unfollowed
        repository_analysis_enabled = True

    if target.is_dir() and (ts_files_scanned or go_files_scanned):
        from actenon_scan.repository.cross_language_reach import (
            analyze_cross_language_reach,
        )
        xlang_kwargs: dict = dict(
            findings=findings,
            capabilities=capabilities,
            ts_files=ts_files_scanned,
            go_files=go_files_scanned,
            max_depth=32,
        )
        try:
            xlang_result = analyze_cross_language_reach(
                target, guard_patterns=rules.guard_patterns, **xlang_kwargs
            )
        except TypeError:
            xlang_result = analyze_cross_language_reach(target, **xlang_kwargs)

        for finding_idx, chain_text in xlang_result.augmented_findings:
            if finding_idx < len(findings):
                f = findings[finding_idx]
                if chain_text and chain_text not in (f.reachability_reason or ""):
                    suffix = (
                        f" [transitive path: {chain_text}]"
                        if f.reachability_reason
                        else f"transitive path: {chain_text}"
                    )
                    f.reachability_reason = (f.reachability_reason or "") + suffix

        for extra_cap in getattr(xlang_result, "new_capabilities", ()):
            capabilities.append(extra_cap)

        for nf in xlang_result.new_findings:
            _finalize_transitive_finding(nf, target, source_cache, suppressions, baseline_findings)
            findings.append(nf)
            lang = (
                "typescript"
                if nf.file.endswith((".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"))
                else ("go" if nf.file.endswith(".go") else "unknown")
            )
            guard_status = "weak" if nf.rule_id.endswith("-WEAK") else (
                "unbound" if nf.rule_id.endswith("-UNBOUND") else ""
            )
            capabilities.append(Capability(
                file=nf.file,
                line=nf.line,
                col=nf.col,
                rule_id=nf.rule_id,
                category=nf.category,
                severity=nf.severity,
                call_text=nf.call_text,
                state=guard_status_to_capability_state(guard_status, True),
                guard_status=guard_status,
                guard_message="",
                confidence=nf.confidence,
                reachability_reason=nf.reachability_reason,
                reachability_source="transitive",
                tier=nf.tier,
                language=lang,
                snippet_hash=nf.snippet_hash,
            ))
            if on_finding is not None and not nf.suppressed:
                on_finding(nf)

        if xlang_result.analysis_error:
            analysis_errors.append(("<cross-language-reach>", xlang_result.analysis_error))
        transitive_followed_count += xlang_result.transitive_followed_count
        transitive_unfollowed_count += xlang_result.transitive_unfollowed_count
        local_call_edges.extend(xlang_result.local_call_edges)
        local_calls_followed += xlang_result.local_calls_followed
        local_calls_unfollowed += xlang_result.local_calls_unfollowed
        repository_analysis_enabled = True

    return (
        transitive_followed_count,
        transitive_unfollowed_count,
        repository_analysis_enabled,
        local_call_edges,
        local_calls_followed,
        local_calls_unfollowed,
    )


def scan_path_parallel(
    target: str | Path,
    *,
    jobs: int,
    config: str | Path | None = None,
    include_globs: list[str] | None = None,
    exclude_globs: list[str] | None = None,
    suppressions: set[tuple[str, str]] | None = None,
    baseline_findings: dict[str, set[str]] | None = None,
    self_package: str | None = None,
    cache: "FileCache | None" = None,
    on_finding: "Callable[[Finding], None] | None" = None,
    repository_analysis: bool = True,
    resource_boundary: bool | None = None,
    include_fixtures: bool = False,
) -> "ScanResult":
    """Scan by sharding the file list across `jobs` processes.

    ``cache`` and ``on_finding`` are honoured the same way as in
    ``scan_path``. The cache directory is passed to each worker (each
    worker constructs its own ``FileCache`` instance pointing at the same
    directory; atomic writes already prevent corruption). The
    ``on_finding`` callback fires in the parent as merged findings are
    iterated, preserving progressive output.
    """
    from concurrent.futures import ProcessPoolExecutor

    target = Path(target)

    # Pass the cache_dir (not the cache object) to workers — FileCache
    # instances are not picklable across process boundaries, but the
    # directory string is. Each worker reconstructs its own FileCache.
    cache_dir = str(cache.cache_dir) if cache is not None and cache.enabled else None

    def serial() -> ScanResult:
        return scan_path(
            target, config=config, include_globs=include_globs,
            exclude_globs=exclude_globs, suppressions=suppressions,
            baseline_findings=baseline_findings, self_package=self_package,
            cache=cache, on_finding=on_finding,
            repository_analysis=repository_analysis,
            resource_boundary=resource_boundary,
            include_fixtures=include_fixtures,
        )

    if jobs <= 1 or not target.is_dir():
        return serial()

    files, _default_excluded_count_parallel = _collect_files(
        target, include_globs, exclude_globs, include_fixtures=include_fixtures
    )
    # Below this size, process startup costs more than the parallelism saves.
    if len(files) < MIN_FILES_FOR_AUTO_PARALLEL:
        return serial()

    if self_package is None:
        self_package = _detect_self_package(target)

    shards: list[list[Path]] = [[] for _ in range(jobs)]
    for i, f in enumerate(files):
        shards[i % jobs].append(f)
    shards = [sh for sh in shards if sh]

    payload = [
        (
            target, sh, config, exclude_globs, self_package, suppressions,
            baseline_findings, cache_dir, resource_boundary, include_fixtures,
        )
        for sh in shards
    ]
    try:
        with ProcessPoolExecutor(max_workers=len(shards)) as pool:
            results = list(pool.map(_scan_shard, payload))
    except Exception:
        # Any parallel failure falls back to the serial path rather than
        # returning a partial scan. A scanner that silently examines less
        # than it was asked to is worse than a slow one.
        return serial()

    merged = ScanResult()
    merged.default_excluded_count = _default_excluded_count_parallel
    for r in results:
        merged.findings.extend(r.findings)
        merged.capabilities.extend(r.capabilities)
        merged.analysis_errors.extend(r.analysis_errors)
        merged.files_scanned += r.files_scanned
        if merged.rules_used is None:
            merged.rules_used = r.rules_used

    parent_rules = load_rules(config)
    if resource_boundary is not None:
        parent_rules.reachability["resource_boundary_enabled"] = bool(resource_boundary)
    if merged.rules_used is None:
        merged.rules_used = parent_rules

    ts_findings, ts_scanned, ts_errors, ts_files_scanned = _scan_typescript_files(
        target, include_globs, exclude_globs,
        guard_patterns=parent_rules.guard_patterns,
    )
    _append_ts_results(
        ts_findings, merged.findings, merged.capabilities,
        suppressions, baseline_findings, on_finding=None,
    )
    merged.files_scanned += ts_scanned
    merged.analysis_errors.extend(ts_errors)

    go_findings_with_hash, go_scanned, go_errors, go_files_scanned = _scan_go_files(
        target, include_globs, exclude_globs,
        guard_patterns=parent_rules.guard_patterns,
    )
    _append_go_results(
        go_findings_with_hash, merged.findings, merged.capabilities,
        suppressions, baseline_findings, on_finding=None,
    )
    merged.files_scanned += go_scanned
    merged.analysis_errors.extend(go_errors)

    unsupported = _collect_unsupported_files(target, include_globs, exclude_globs)
    if ts_scanned > 0:
        ts_exts = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")
        ts_file_set = {f for f, _ in unsupported if f.endswith(ts_exts)}
        unsupported = [(f, l) for f, l in unsupported if f not in ts_file_set]
    if go_scanned > 0:
        unsupported = [(f, l) for f, l in unsupported if not f.endswith(".go")]
    merged.unsupported_files = unsupported

    if repository_analysis:
        (
            merged.transitive_followed_count,
            merged.transitive_unfollowed_count,
            merged.repository_analysis_enabled,
            merged.local_call_edges,
            merged.local_calls_followed,
            merged.local_calls_unfollowed,
        ) = _run_repository_augmentation(
            target=target,
            rules=parent_rules,
            py_files=files,
            ts_files_scanned=ts_files_scanned,
            go_files_scanned=go_files_scanned,
            findings=merged.findings,
            capabilities=merged.capabilities,
            analysis_errors=merged.analysis_errors,
            suppressions=suppressions,
            baseline_findings=baseline_findings,
            on_finding=None,
        )

    merged.findings.sort(key=lambda f: (f.file, f.line))

    # Progressive output: fire on_finding for each unsuppressed merged finding,
    # in the parent process.
    if on_finding is not None:
        for f in merged.findings:
            if not f.suppressed:
                on_finding(f)

    return merged


def scan_path(
    target: str | Path,
    *,
    config: str | Path | None = None,
    include_globs: list[str] | None = None,
    exclude_globs: list[str] | None = None,
    suppressions: set[tuple[str, str]] | None = None,
    baseline_findings: dict[str, set[str]] | None = None,
    self_package: str | None = None,
    explicit_files: list[Path] | None = None,
    cache: "FileCache | None" = None,
    on_finding: "Callable[[Finding], None] | None" = None,
    # Task 5-A1: repository-level analysis is now ON by default. The
    # repo layer AUGMENTS per-file findings (never suppresses) with
    # sinks in helpers only reachable transitively from @tool
    # entrypoints — Claude's review case: ``@mcp.tool() def my_tool():
    # helper()`` where ``helper`` does ``requests.post(...)``. The
    # per-file scan misses the sink because ``helper`` isn't
    # @tool-decorated; the repo layer catches it via transitive
    # reachability. Pass ``repository_analysis=False`` to opt out
    # (backwards-compat with pre-5-A1 behaviour).
    repository_analysis: bool = True,
    # Task 4c: resource-boundary entry points (web route handlers) are
    # OPT-IN. A route decorator is not evidence that an agent is
    # involved. Enable with --resource-boundary or the config key
    # reachability.resource_boundary_enabled. When True, qualified
    # forms like @app.get and @router.post are detected; bare forms
    # like @get and @post are NEVER detected (they match @patch from
    # unittest.mock).
    resource_boundary: bool | None = None,
    # Phase 3.2 (A5): include actenon-scan's own test fixtures in the
    # scan. Default False — the fixtures are the scanner's own test code,
    # not the user's blast radius. When True, **/tests/fixtures/** is
    # NOT excluded by default patterns.
    include_fixtures: bool = False,
) -> ScanResult:
    """Scan a file or directory for the execution gap.

    Args:
        self_package: The package name of the repo being scanned (e.g., "crewai"
            when scanning the crewAI repo). When set, the agent_framework_import
            reachability signal is suppressed for that package, preventing
            self-scan noise (every file in a framework's own repo imports the
            framework). Auto-detected from pyproject.toml if not provided.
        cache: Optional content-hash cache (Work Order 2, Part 4.4). When
            provided, per-file findings are cached by content hash + config
            hash + scanner version. A cache hit returns identical findings
            (RULE 5: cache never changes findings). A cache miss falls
            through to a fresh scan.
        on_finding: Optional callback invoked for each finding as it is
            discovered (Work Order 2, Part 4.1 — progressive output).
            The callback receives a Finding object. Findings may arrive
            in non-deterministic order; the final ScanResult.findings
            list is sorted by file/line for stable output.
        repository_analysis: Whether to run the repository-level
            augmentation pass (call-graph + transitive reachability +
            effect summaries). Default ``True`` (Task 5-A1) — the repo
            layer AUGMENTS per-file findings with sinks in helpers
            only reachable transitively from @tool entrypoints. The
            repo layer never suppresses existing findings. Pass
            ``False`` for backwards-compat with pre-5-A1 behaviour
            (per-file scan only). The CLI exposes this as the
            ``--no-repository-analysis`` opt-out flag.
    """
    rules = load_rules(config)
    # Task 4c: apply resource_boundary flag to the loaded ruleset so it
    # is part of the cache key (a scan with it on cannot return results
    # cached from a scan with it off).
    if resource_boundary is not None:
        rules.reachability["resource_boundary_enabled"] = bool(resource_boundary)
    target = Path(target)
    # Task 5-A1: disclosure counts. Initialised to defaults here and
    # populated from RepositoryAnalysisResult inside the repo block
    # below. ``repository_analysis_enabled`` distinguishes "the repo
    # layer ran and found 0/0" from "the user disabled the repo layer"
    # — needed by the clean-scan disclosure line.
    transitive_followed_count = 0
    transitive_unfollowed_count = 0
    repository_analysis_enabled = False
    # Cross-language reachability (TS+Go) — initialised here so the
    # final ScanResult assembly never sees an unbound name even if
    # the xlang block below doesn't run (Python-only target, opt-out
    # flag, etc.).
    ts_files_scanned: list[Path] = []
    go_files_scanned: list[Path] = []
    repo_result_local_call_edges: list[dict] = []
    repo_result_local_calls_followed = 0
    repo_result_local_calls_unfollowed = 0
    xlang_local_call_edges: list[dict] = []
    xlang_local_calls_followed = 0
    xlang_local_calls_unfollowed = 0
    # --changed-only supplies the exact file list from the git diff. Walking
    # the whole tree and then glob-filtering it down to 1-3 files was the fixed
    # cost that dominated the pre-commit path.
    if explicit_files is not None:
        files = [f for f in explicit_files if f.exists() and f.suffix == ".py"]
        _default_excluded_count = 0
    else:
        files, _default_excluded_count = _collect_files(target, include_globs, exclude_globs, include_fixtures=include_fixtures)
    # With an explicit file list (--changed-only), classify unsupported files
    # by checking each file's suffix directly — no tree walk needed.
    # This was previously skipped entirely (unsupported_files = []) for perf,
    # which meant --changed-only on a PR touching only .go files reported clean.
    if explicit_files is not None:
        unsupported_files = _classify_explicit_unsupported(explicit_files, target)
    else:
        unsupported_files = _collect_unsupported_files(target, include_globs, exclude_globs)
    findings: list[Finding] = []
    capabilities: list[Capability] = []
    analysis_errors: list[tuple[str, str]] = []

    # Auto-detect self_package from pyproject.toml if not provided
    if self_package is None:
        self_package = _detect_self_package(target)

    # Pre-compile sink substrings for fast pre-filtering.
    # Skip files that contain NONE of these substrings — they cannot
    # produce a finding and parsing them wastes time.
    SINK_SUBSTRINGS = frozenset({
        "subprocess", "os.remove", "os.unlink", "os.system", "shutil",
        "stripe", "requests.post", "requests.put", "requests.delete",
        "boto3", "sqlite3", "exec(", "execSync", "spawn", "system(",
        "fetch(", "fs.rm", "fs.writeFile", "fs.unlink", "rimraf",
        "rmtree", "delete", "DROP", "DELETE", "TRUNCATE",
        "execute(", "executemany", "executescript",
        "open(", "write(", "send(", "post_message", "postMessage",
        "kubectl", "terraform", "helm", "docker", "container",
        "put_user_policy", "attach_role", "create_access_key",
        "terminate_instances", "delete_objects", "delete_table",
        "delete_db_instance", "delete_stack", "delete_function",
        "page.", "selenium", "playwright", "browser",
        "click(", "fill(", "goto(", "navigate(",
        "eval(", "exec_module", "importlib",
        "chmod", "chown", "write_text", "write_bytes",
        "prisma", "knex", "mongoose",
        "iam", "policy", "role", "user", "group",
        "mail", "email", "slack", "twilio", "sns", "ses",
        "cursor", "connection", "session",
        "cmd", "command", "shell", "terminal",
        "refund", "charge", "payout", "transfer",
        "api_key", "token", "secret", "credential",
        "launch", "deploy", "scale", "rollback",
        "create_repo", "create_issue", "create_branch",
        "httpx", "aiohttp", "urllib", "requests",
        "git", "Repo", "push", "commit", "reset",
        "send_keys", "click", "fill",
        "rename", "move", "replace",
        "Path(", "pathlib",
    })

    REACH_MARKERS = _reachability_markers(rules.reachability)

    for filepath in files:
        rel = str(filepath.relative_to(target) if target.is_dir() else filepath.name)
        try:
            # utf-8-sig strips a UTF-8 BOM if present. Windows-based developers
            # and some Linux editors save files with BOMs; without this, those
            # files raise SyntaxError under ast.parse and silently miss real
            # findings.
            source = filepath.read_text(encoding="utf-8-sig")
        except (UnicodeDecodeError, OSError) as exc:
            analysis_errors.append((rel, f"{type(exc).__name__}: {exc}"))
            continue

        # ── Cache lookup (Work Order 2, Part 4.4) ──
        # Check the content-hash cache before running the full per-file
        # analysis. A cache hit returns identical findings (RULE 5: cache
        # never changes findings). A cache miss falls through to the
        # fresh scan below, and the result is stored at the end.
        #
        # Phase 2 (D1): capabilities are now cached alongside findings.
        # Declarative-guard suppression is PRESERVED across a cache hit
        # (it follows from file content, which is what the cache key hashes).
        # Only user-supplied suppression (baseline, inline) is reset and
        # re-applied, because that can change between runs without the
        # file changing.
        _cached_file_error: str | None = None
        if cache is not None:
            cached = cache.findings_for(source, rel, rules)
            if cached is not None:
                cached_findings, _cached_file_error, cached_caps = cached
                # Phase 2: restore cached capabilities so the capability
                # summary agrees with the findings count.
                for cc in cached_caps:
                    capabilities.append(cc)
                for cf in cached_findings:
                    # Phase 2 (D1): DON'T reset declarative-guard
                    # suppression. It follows from file content (which the
                    # cache key hashes), so it's sound to preserve.
                    # Only reset USER-SUPPLIED suppression (baseline, inline)
                    # because that can change between runs.
                    _was_declarative = (
                        cf.suppressed
                        and cf.suppression_reason.startswith("declarative_guard:")
                    )
                    # Reset only user-supplied suppression
                    if not _was_declarative:
                        cf.suppressed = False
                        cf.suppression_reason = ""
                    if is_suppressed(suppressions, rel, cf.rule_id, cf.line):
                        cf.suppressed = True
                        cf.suppression_reason = "inline_suppression"
                    if is_in_baseline(baseline_findings, rel, cf.rule_id, cf.snippet_hash):
                        cf.suppressed = True
                        # Don't overwrite a more-specific reason.
                        if not cf.suppression_reason:
                            cf.suppression_reason = "baseline"
                    findings.append(cf)
                    if on_finding is not None and not cf.suppressed:
                        on_finding(cf)
                if _cached_file_error:
                    analysis_errors.append((rel, _cached_file_error))
                continue  # cache hit — skip the rest of the per-file work

        # Pre-filter: skip files without any sink substring.
        # BUT only skip after confirming the file parses — a file with
        # a syntax error must be recorded in analysis_errors, not
        # silently skipped. Files without sink substrings are still
        # parsed (cheaply) so that detector crashes are caught.
        has_sink_substring = any(s in source for s in SINK_SUBSTRINGS)

        try:
            tree = ast.parse(source, filename=str(filepath))
        except SyntaxError as exc:
            analysis_errors.append((rel, f"{type(exc).__name__}: {exc}"))
            # Cache the error so subsequent runs don't re-parse this file.
            if cache is not None:
                cache.store(source, rel, rules, [], f"SyntaxError: {exc}")
            continue

        # Reachability short-circuit. If no token in this file could make any
        # sink agent-reachable, no finding can survive detect_reachability, so
        # the entire rule pass is skipped. Sound by construction: the marker
        # set is derived from the same config the detector uses.
        has_reach_marker = any(m in source for m in REACH_MARKERS)

        if not has_sink_substring or not has_reach_marker:
            # Previously this ran _find_declarative_guarded_classes here and
            # threw the result away, purely so a detector crash would surface.
            # Profiling put that discarded call at ~25% of a langchain scan.
            # A file skipped here cannot produce a finding, so the only thing
            # lost is crash reporting on files that yield nothing. Recorded in
            # FINDINGS.md.
            # Cache the empty result so subsequent runs skip this file too.
            if cache is not None:
                cache.store(source, rel, rules, [], None)
            continue

        # Track per-file findings for caching. Findings for this file
        # start at this index in the findings list.
        # Set when a result used files beside this one: not covered by the cache key.
        uses_sibling_files = False
        _per_file_start = len(findings)
        _per_file_cap_start = len(capabilities)
        _per_file_error: str | None = None

        # tree is already parsed above; no need to re-parse
        try:
            # One parent map per file, shared with detect_sinks. Profiling
            # showed the identical map being built twice (~12% of a scan).
            parent_map = _build_parent_map_for_engine(tree)
            sink_findings = detect_sinks(
                tree, str(filepath), rules.sinks, parent_map=parent_map
            )
            if not sink_findings:
                continue
            # Detect declarative guards (class attributes, decorators, constructor params)
            declarative_guarded_classes = _find_declarative_guarded_classes(tree, rules.reachability)

            # Task 2: Compute same-class method reachability for this file.
            # This finds methods that are transitively reachable via
            # self.x() calls from agent-reachable entrypoints in the
            # same class. Sinks in these methods would be missed by the
            # per-file reachability check (which only flags sinks
            # directly inside @tool-decorated functions).
            from actenon_scan.detectors.reachability import (
                detect_same_class_method_reachability,
                detect_module_level_reachability,
            )
            same_class_reachable = detect_same_class_method_reachability(
                tree, rules.reachability, self_package=self_package
            )
            # Phase 5.1: also check module-level function reachability
            # (follow_local_calls_depth_1). When an agent-reachable
            # function calls a module-level function by bare name,
            # follow it one hop at MEDIUM confidence.
            module_level_reachable = detect_module_level_reachability(
                tree, rules.reachability, self_package=self_package
            )

            for sf in sink_findings:
                reach = detect_reachability(tree, sf.line, rules.reachability, self_package=self_package)
                enclosing = None
                is_indirect_local_helper = False
                if reach.confidence == "none":
                    # Task 2: Check if this sink is in a method that is
                    # same-class-reachable from an agent entrypoint.
                    from actenon_scan.detectors.reachability import (
                        _find_enclosing_function,
                    )
                    enclosing = _find_enclosing_function(tree, sf.line)
                    if enclosing is not None and enclosing.lineno in same_class_reachable:
                        signal, hops = same_class_reachable[enclosing.lineno]
                        reach = ReachabilityResult(
                            confidence="medium",
                            signals=[f"{signal}({hops}_hops)"],
                        )
                        is_indirect_local_helper = True
                    elif enclosing is not None and enclosing.lineno in module_level_reachable:
                        # Phase 5.1: module-level function reachability
                        signal, hops = module_level_reachable[enclosing.lineno]
                        reach = ReachabilityResult(
                            confidence="medium",
                            signals=[f"{signal}({hops}_hops)"],
                        )
                        is_indirect_local_helper = True
                    else:
                        continue  # not agent-reachable — skip

                # Severity escalated from a parameter is kept only when the
                # sink's own function is an actual tool handler: there the
                # parameter is a model-supplied tool argument. In a helper, a
                # same-class method or a workflow step (MetaGPT Action.run),
                # parameters come from the surrounding code.
                if sf.escalated_by == "derives_from_param" and not (
                    helper_param_escalates(
                        tree, _sink_call(tree, sf), sf.escalate_when,
                        rules.reachability.get("tool_methods", []),
                    )
                    if reach.signals[:1] == ["tool_base_class_helper"]
                    else escalation_source_is_tool_handler(tree, sf.line, reach)
                ):
                    sf.severity = sf.base_severity or sf.severity

                # Suppress file-deletion findings inside `finally` blocks
                # when the deleted path is a temp file (created with
                # tempfile in the same function). This is cleanup, not
                # a consequential action.
                if sf.category in ("data_destruction", "file_mutation") and _is_in_finally_cleanup(tree, sf.line, source):
                    continue

                # v2 guard check with dominance, binding, and result-use analysis
                # Find the sink AST node for binding analysis
                sink_node = _find_call_at_line(tree, sf.line)
                guard_result = check_guard(tree, sf.line, rules.guard_patterns, sink_node=sink_node)
                reach_source_str = "handler"
                if (
                    not guard_result.guarded
                    and is_indirect_local_helper
                    and enclosing is not None
                ):
                    caller_guard = _check_same_file_caller_guard_dominance(
                        tree,
                        enclosing,
                        rules.reachability,
                        rules.guard_patterns,
                        self_package=self_package,
                    )
                    if caller_guard.guarded:
                        guard_result = caller_guard
                        reach_source_str = "local_helper"

                # Configuration bounds, inventoried rather than reported: a
                # dominating read-only gate that is on by default, or a file
                # path proven to stay inside a configured root.
                if not guard_result.guarded:
                    bound, read_siblings = readonly_gate_dominates(tree, sf.line, parent_map, filepath)
                    uses_sibling_files = uses_sibling_files or read_siblings
                    if not bound and sf.category in ("data_destruction", "file_mutation"):
                        bound = path_confined_to_root(tree, _sink_call(tree, sf), parent_map)
                    if bound:
                        guard_result = GuardCheckResult(guarded=True, message=bound)

                # Work Order 2, Phase 2: record a Capability for every
                # agent-reachable sink, including guarded ones. Guarded
                # sinks become GUARD_FOUND capabilities rather than being
                # silently discarded.
                guard_status_str = "guarded" if guard_result.guarded else (
                    "weak" if guard_result.weak else (
                        "unbound" if guard_result.unbound else ""
                    )
                )
                cap_state = guard_status_to_capability_state(guard_status_str, True)
                capability = Capability(
                    file=rel,
                    line=sf.line,
                    col=sf.col,
                    rule_id=sf.rule_id,
                    category=sf.category,
                    severity=sf.severity,
                    call_text=sf.call_text,
                    state=cap_state,
                    guard_status=guard_status_str,
                    guard_message=guard_result.message,
                    confidence=reach.confidence,
                    reachability_reason=", ".join(reach.signals),
                    reachability_source=reach_source_str,
                    tier=_assign_tier(rel),
                    language="python",
                    snippet_hash=_compute_snippet_hash(source, sf.line),
                )
                capabilities.append(capability)

                if guard_result.guarded:
                    continue  # guard dominates — recorded as GUARD_FOUND, no finding needed
                # WEAK and UNBOUND findings are kept but with reduced severity

                # Check declarative guards (class-level authorization)
                declarative_suppressed = _is_in_declarative_guarded_class(
                    tree, sf.line, declarative_guarded_classes, parent_map,
                    reachability_cfg=rules.reachability,
                )
                if declarative_suppressed and not (guard_result.weak or guard_result.unbound):
                    capability.state = guard_status_to_capability_state("guarded", True)
                    capability.guard_status = "guarded"
                    capability.guard_message = f"declarative guard: {declarative_suppressed}"

                severity = sf.severity
                if reach.confidence == "medium":
                    severity = _downgrade_severity(severity)

                # Apply guard soundness severity modifiers
                rule_id = sf.rule_id
                description = sf.description
                if guard_result.weak:
                    severity = "low"
                    rule_id = f"{sf.rule_id}-WEAK"
                    description = f"{sf.description} (guard call found but return value discarded)"
                elif guard_result.unbound:
                    severity = "medium"
                    rule_id = f"{sf.rule_id}-UNBOUND"
                    description = f"{sf.description} (guard call found but not parameter-bound to sink)"

                snippet_hash = _compute_snippet_hash(source, sf.line)

                finding = Finding(
                    file=rel,
                    line=sf.line,
                    col=sf.col,
                    rule_id=rule_id,
                    category=sf.category,
                    severity=severity,
                    confidence=reach.confidence,
                    description=description,
                    call_text=sf.call_text,
                    remediation=_remediation_hint(sf.category),
                    snippet_hash=snippet_hash,
                    tier=_assign_tier(rel),
                    reachability_reason=", ".join(reach.signals),
                )

                # Apply declarative guard suppression
                if declarative_suppressed:
                    finding.suppressed = True
                    finding.suppression_reason = f"declarative_guard:{declarative_suppressed}"

                # Check inline suppression
                if is_suppressed(suppressions, rel, rule_id, sf.line):
                    finding.suppressed = True
                    finding.suppression_reason = "inline_suppression"

                # Check baseline
                if is_in_baseline(baseline_findings, rel, rule_id, snippet_hash):
                    finding.suppressed = True
                    if not finding.suppression_reason:
                        finding.suppression_reason = "baseline"

                findings.append(finding)
                # ── Progressive output (Work Order 2, Part 4.1) ──
                # Invoke the callback for each finding as it is discovered.
                if on_finding is not None and not finding.suppressed:
                    on_finding(finding)
        except Exception as exc:
            # One malformed file should never zero out an entire repo.
            # Record the error so users see what got skipped (and tests
            # can assert on it via result.analysis_errors).
            analysis_errors.append((rel, f"{type(exc).__name__}: {exc}"))
            _per_file_error = f"{type(exc).__name__}: {exc}"
            import sys
            print(f"actenon-scan: warning: analysis error in {rel}, skipping", file=sys.stderr)

        # ── Cache store (Work Order 2, Part 4.4) ──
        # Store the per-file findings + error so subsequent runs get a
        # cache hit. The cache key incorporates content hash + config
        # hash + scanner version, so any change invalidates correctly.
        if cache is not None and not uses_sibling_files:
            _per_file_findings = findings[_per_file_start:]
            # Phase 2 (D1): cache capabilities alongside findings so a
            # cache hit produces the same capability summary.
            _per_file_caps = capabilities[_per_file_cap_start:]
            cache.store(source, rel, rules, _per_file_findings, _per_file_error,
                        capabilities=_per_file_caps)

    # ── TypeScript/JavaScript analysis (if the [typescript] extra is installed) ──
    if explicit_files is not None:
        ts_explicit = [f for f in explicit_files if f.suffix.lower() in {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}]
        if ts_explicit:
            ts_findings, ts_scanned, ts_errors, ts_files_scanned = _scan_typescript_files(
                target, include_globs, exclude_globs, explicit_files=ts_explicit,
                guard_patterns=rules.guard_patterns,
            )
        else:
            ts_findings, ts_scanned, ts_errors, ts_files_scanned = [], 0, [], []
    else:
        ts_findings, ts_scanned, ts_errors, ts_files_scanned = _scan_typescript_files(
            target, include_globs, exclude_globs,
            guard_patterns=rules.guard_patterns,
        )
    if ts_findings:
        _append_ts_results(
            ts_findings, findings, capabilities,
            suppressions, baseline_findings, on_finding=on_finding,
        )
    analysis_errors.extend(ts_errors)

    # If TypeScript was scanned, remove those files from unsupported_files
    if ts_scanned > 0:
        ts_file_set = {f for f, _ in unsupported_files if f.endswith((".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"))}
        unsupported_files = [(f, l) for f, l in unsupported_files if f not in ts_file_set]

    # ── Go analysis (if the [go] extra is installed) ──
    go_findings_with_hash, go_scanned, go_errors, go_files_scanned = _scan_go_files(
        target, include_globs, exclude_globs,
        explicit_files=explicit_files,
        guard_patterns=rules.guard_patterns,
    )
    if go_findings_with_hash:
        _append_go_results(
            go_findings_with_hash, findings, capabilities,
            suppressions, baseline_findings, on_finding=on_finding,
        )
    analysis_errors.extend(go_errors)
    if go_scanned > 0:
        unsupported_files = [(f, l) for f, l in unsupported_files if not f.endswith(".go")]

    total_scanned = len(files) + ts_scanned + go_scanned

    # ── Repository-level & cross-language augmentation ─────────────────
    local_call_edges: list[dict] = []
    local_calls_followed = 0
    local_calls_unfollowed = 0
    if repository_analysis:
        (
            transitive_followed_count,
            transitive_unfollowed_count,
            repository_analysis_enabled,
            local_call_edges,
            local_calls_followed,
            local_calls_unfollowed,
        ) = _run_repository_augmentation(
            target=target,
            rules=rules,
            py_files=files,
            ts_files_scanned=ts_files_scanned,
            go_files_scanned=go_files_scanned,
            findings=findings,
            capabilities=capabilities,
            analysis_errors=analysis_errors,
            suppressions=suppressions,
            baseline_findings=baseline_findings,
            on_finding=on_finding,
        )

    return ScanResult(
        findings=findings,
        files_scanned=total_scanned,
        rules_used=rules,
        capabilities=capabilities,
        analysis_errors=analysis_errors,
        unsupported_files=unsupported_files,
        transitive_followed_count=transitive_followed_count,
        transitive_unfollowed_count=transitive_unfollowed_count,
        repository_analysis_enabled=repository_analysis_enabled,
        default_excluded_count=_default_excluded_count,
        local_call_edges=local_call_edges,
        local_calls_followed=local_calls_followed,
        local_calls_unfollowed=local_calls_unfollowed,
    )


@dataclass
class TSFindingWithFile:
    """TSFinding with file path and confidence for the engine."""
    file: str
    rule_id: str
    category: str
    severity: str
    description: str
    line: int
    col: int
    call_text: str
    confidence: str = "high"
    guard_status: str = ""
    guard_message: str = ""
    snippet_hash: str = ""
    reachability_reason: str = ""


def _scan_typescript_files(
    target: Path,
    include_globs: list[str] | None,
    exclude_globs: list[str] | None,
    explicit_files: list[Path] | None = None,
    guard_patterns: list[str] | None = None,
) -> tuple[list, int, list[tuple[str, str]], list[Path]]:
    """Scan TypeScript/JavaScript files if the [typescript] extra is installed.

    Returns ``(findings, files_scanned_count, errors, files_list)`` — a
    4-tuple on EVERY return path. The fourth element is the list of TS/JS
    file Paths that were scanned (passed to the cross-language reachability
    layer). On every fallback path (extra not installed, ImportError,
    target is a file with the wrong suffix, no TS files in tree), the
    fourth element is the empty list ``[]`` — never fabricated data.

    ``guard_patterns`` is the user-configured guard name list from
    .actenon-scan.json. Work Order 1.5: passed through to the TS detector
    so that custom guards are recognised (parity with Python/Go).
    """
    try:
        from actenon_scan.detectors.typescript import (
            is_typescript_extra_available,
            analyze_typescript_file,
            TSFinding,
        )
    except ImportError:
        # [typescript] extra not installed (base install / built wheel
        # without extras). Must return a 4-tuple — unpacking callers
        # expect exactly four values. The empty file list is the
        # correct value here: there are no TS files to feed to the
        # cross-language reachability layer.
        return ([], 0, [], [])

    if not is_typescript_extra_available():
        # Same contract as the ImportError branch above. The TS parser
        # is unavailable; we cannot scan any TS files. The empty file
        # list prevents the cross-language layer from fabricating a
        # TS analysis on files we couldn't parse.
        return ([], 0, [], [])

    # Collect TS/JS files
    ts_suffixes = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
    ts_files: list[Path] = []

    if explicit_files is not None:
        # --changed-only: never walk the tree, use the diff's own file list.
        ts_files = [f for f in explicit_files if f.suffix.lower() in ts_suffixes and f.exists()]
    elif target.is_file():
        if target.suffix.lower() in ts_suffixes:
            ts_files = [target]
    else:
        # Use the same exclude logic as _collect_files
        default_dir_excludes = [
            ".git/**", ".hg/**", ".svn/**",
            ".venv/**", "venv/**", "env/**", ".env/**",
            "node_modules/**", "bower_components/**",
            "__pycache__/**", "*.pyc",
            "build/**", "dist/**", "target/**",
            ".eggs/**", "*.egg-info/**",
            ".mypy_cache/**", ".ruff_cache/**",
        ]
        exclude = list(exclude_globs or [])
        exclude.extend(default_dir_excludes)

        # TS/JS test-file exclusion — mirrors the Python analyser's
        # test_*.py / *_test.py exclusion. The three TS false positives
        # in the MCP servers repo were all in .test.ts files
        # (beforeEach/afterEach cleanup using fs.writeFile and fs.rm).
        # These are test fixtures, not agent tool code.
        ts_test_excludes = [
            "**/__tests__/**",
            "**/__mocks__/**",
            "**/*.test.ts",
            "**/*.test.tsx",
            "**/*.test.mts",
            "**/*.test.cts",
            "**/*.test.js",
            "**/*.test.jsx",
            "**/*.test.mjs",
            "**/*.test.cjs",
            "**/*.spec.ts",
            "**/*.spec.tsx",
            "**/*.spec.mts",
            "**/*.spec.cts",
            "**/*.spec.js",
            "**/*.spec.jsx",
            "**/*.spec.mjs",
            "**/*.spec.cjs",
            "**/*.bench.ts",
            "**/*.bench.js",
            # Minified bundles, by name only. A line-length heuristic would also
            # skip real tools that embed HTML or images.
            "**/*.min.js",
            "**/*.min.mjs",
            # Vitest type-check suites (typecheck.include): type-checked, never run.
            "**/*.test-d.ts",
            "**/*.test-d.mts",
            "**/*.test-d.cts",
            "**/*.spec-d.ts",
            "**/*.spec-d.mts",
            "**/*.spec-d.cts",
        ]
        # Only add test excludes if the user didn't explicitly include test files
        if not any("test" in (g or "").lower() or "spec" in (g or "").lower() for g in (include_globs or [])):
            exclude.extend(ts_test_excludes)

        import os as _os
        pruned_ts_dirs = {
            ".git", ".hg", ".svn", ".venv", "venv", "env", ".env",
            "node_modules", "bower_components", "__pycache__",
            "build", "dist", "target", ".eggs", ".mypy_cache", ".ruff_cache",
            ".tox", ".cache", ".pytest_cache",
        }
        for root, dirs, fnames in _os.walk(target):
            dirs[:] = [d for d in dirs if d not in pruned_ts_dirs]
            for fname in fnames:
                filepath = Path(root) / fname
                if filepath.suffix.lower() not in ts_suffixes:
                    continue
                rel = str(filepath.relative_to(target))
                excluded = False
                for pattern in exclude:
                    if _glob_match(rel, pattern):
                        excluded = True
                        break
                if excluded:
                    continue
                if include_globs and not any(_glob_match(rel, pat) for pat in include_globs):
                    continue
                ts_files.append(filepath)

    all_findings: list[TSFindingWithFile] = []
    errors: list[tuple[str, str]] = []

    for filepath in ts_files:
        rel = str(filepath.relative_to(target) if target.is_dir() else filepath.name)
        ts_findings, file_errors = analyze_typescript_file(filepath, guard_patterns=guard_patterns)
        file_source_text: str | None = None
        if ts_findings:
            try:
                file_source_text = filepath.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                file_source_text = ""
        for f in ts_findings:
            shash = _compute_snippet_hash(file_source_text, f.line) if file_source_text else ""
            all_findings.append(TSFindingWithFile(
                file=rel,
                rule_id=f.rule_id,
                category=f.category,
                severity=f.severity,
                description=f.description,
                line=f.line,
                col=f.col,
                call_text=f.call_text,
                confidence="high",
                guard_status=f.guard_status,
                guard_message=f.guard_message,
                snippet_hash=shash,
                reachability_reason=getattr(f, "reachability_reason", ""),
            ))
        errors.extend(file_errors)

    return (all_findings, len(ts_files), errors, list(ts_files))




def _collect_files(
    target: Path,
    include_globs: list[str] | None,
    exclude_globs: list[str] | None,
    include_fixtures: bool = False,
) -> list[Path]:
    """Collect .py files to scan, respecting include/exclude globs.

    When no --include globs are specified, ALL .py files in the target
    directory are scanned. Test files are skipped by default (test_*.py,
    *_test.py, files in tests/ or test/ directories) to reduce noise —
    use --include to override or --exclude to add patterns.
    """

    if target.is_file():
        return ([target] if target.suffix == ".py" else []), 0

    # Collect all .py files recursively — use os.walk for speed
    # (pathlib.rglob is ~2x slower on large trees)
    import os as _os
    all_py_files = []
    for root, dirs, files in _os.walk(target):
        # Prune excluded dirs in-place (avoids walking them)
        dirs[:] = [d for d in dirs if d not in ('.git', '.hg', '.svn', '.venv', 'venv',
                       'env', '.env', '__pycache__', 'node_modules', 'bower_components',
                       'build', 'dist', 'target', '.eggs', '.mypy_cache', '.ruff_cache',
                       '.tox', '.cache', '.pytest_cache', '.coverage', 'htmlcov')]
        for f in files:
            if f.endswith('.py'):
                all_py_files.append(Path(root) / f)

    # If no include globs specified, scan all .py files (minus excludes)
    if not include_globs:
        include_globs = ["**/*.py"]

    # Default excludes: virtual envs, build dirs, and dependency dirs.
    # These always cause false positives (vendored code, installed packages,
    # build artifacts) and should never be scanned unless the user explicitly
    # includes them.
    #
    # NOTE: examples/, cookbook/, samples/, docs/ are NOT excluded — they are
    # tiered as "example" findings instead. See _assign_tier().
    default_dir_excludes = [
        ".git/**", ".hg/**", ".svn/**",
        ".venv/**", "venv/**", "env/**", ".env/**",
        ".actenon-env/**", ".scan-env/**", ".scan-venv/**", ".tox/**",
        ".cache/**", ".pytest_cache/**",
        "node_modules/**", "bower_components/**",
        "__pycache__/**", "*.pyc",
        "build/**", "dist/**", "target/**",
        ".eggs/**", "*.egg-info/**",
        ".mypy_cache/**", ".ruff_cache/**",
        ".coverage/**", "htmlcov/**",
        # Actenon's own shipped test fixtures (defensive — the wheel also
        # excludes them now, but this catches source-checkout scans).
        # Phase 3.2 (A5): skipped when --include-fixtures is passed.
    ]
    if not include_fixtures:
        default_dir_excludes.append("**/tests/fixtures/**")

    # Detect virtual environments by marker file (pyvenv.cfg). Any directory
    # containing pyvenv.cfg is a venv, regardless of its name. This catches
    # arbitrarily-named venvs like .scan-venv, my-env, etc.
    venv_dirs: set[str] = set()
    for cfg in target.rglob("pyvenv.cfg"):
        # The venv root is the directory containing pyvenv.cfg
        venv_root = cfg.parent
        try:
            rel = venv_root.relative_to(target)
            venv_dirs.add(str(rel))
        except ValueError:
            pass
    for venv_dir in venv_dirs:
        default_dir_excludes.append(f"{venv_dir}/**")

    # Default excludes: test files (unless user explicitly includes them)
    # We exclude test_*.py and *_test.py files at ANY depth in the tree,
    # plus conftest.py. We do NOT exclude tests/ directories themselves
    # (they may contain agent tool fixtures that aren't named test_*.py).
    default_test_excludes = [
        "**/test_*.py",
        "**/*_test.py",
        "**/conftest.py",
    ]
    exclude = list(exclude_globs or [])

    # Always exclude venv/build/dependency dirs (user can't override via
    # --include; if they really want to scan a venv, they should point
    # scan_path directly at it).
    exclude.extend(default_dir_excludes)

    # Only add default test excludes if the user didn't explicitly include test files
    if not any("test" in g.lower() for g in (include_globs or [])):
        exclude.extend(default_test_excludes)

    files = []
    default_excluded_count = 0
    # Phase 3.3 (D10): count files excluded by DEFAULT patterns (not
    # user-supplied --exclude). These are the silent excludes that
    # must be disclosed.
    default_exclude_patterns = set(default_dir_excludes + default_test_excludes)

    for filepath in all_py_files:
        rel = filepath.relative_to(target)
        rel_str = str(rel)

        # Check excludes
        excluded = False
        excluded_by_default = False
        for pattern in exclude:
            if _glob_match(rel_str, pattern):
                excluded = True
                if pattern in default_exclude_patterns:
                    excluded_by_default = True
                break
        if excluded:
            if excluded_by_default:
                default_excluded_count += 1
            continue

        # Check includes — if any include matches, the file is included
        included = False
        for pattern in include_globs:
            if _glob_match(rel_str, pattern):
                included = True
                break
        if included:
            files.append(filepath)

    return files, default_excluded_count


# File extensions recognised as source but not analysable by the base install.
# The [typescript] extra adds support for the TypeScript/JavaScript family.
# Entries map suffix -> (language_name, extra_required).
# Suffix table for recognised-but-unsupported source files.
# Value: (language_name, extra_required_or_NONE, is_supported_when_extra_installed)
#   - extra_required = "typescript" → behind an installable extra
#   - extra_required = None         → not supported at all (no extra exists)
# The third element distinguishes "install the extra" from "not supported."
_UNSUPPORTED_SUFFIXES: dict[str, tuple[str, str | None]] = {
    # Behind the [typescript] extra
    ".ts": ("TypeScript", "typescript"),
    ".tsx": ("TypeScript (TSX)", "typescript"),
    ".mts": ("TypeScript", "typescript"),
    ".cts": ("TypeScript", "typescript"),
    ".js": ("JavaScript", "typescript"),
    ".jsx": ("JavaScript (JSX)", "typescript"),
    ".mjs": ("JavaScript", "typescript"),
    ".cjs": ("JavaScript", "typescript"),
    # Not supported at all — no extra exists
    ".go": ("Go", "go"),
    ".rs": ("Rust", None),
    ".java": ("Java", None),
    ".kt": ("Kotlin", None),
    ".rb": ("Ruby", None),
    ".php": ("PHP", None),
    ".cs": ("C#", None),
    ".swift": ("Swift", None),
    ".scala": ("Scala", None),
    ".c": ("C", None),
    ".cpp": ("C++", None),
    ".h": ("C/C++ header", None),
    ".py": ("Python", None),  # never unsupported, but needed for classification
}


def _is_typescript_extra_available() -> bool:
    """Check whether the [typescript] extra is installed (tree-sitter available)."""
    try:
        import tree_sitter  # noqa: F401
        import tree_sitter_typescript  # noqa: F401  # fixed: was tree_sitter_typesscript
        return True
    except ImportError:
        return False


def _is_go_extra_available() -> bool:
    """Check whether the [go] extra is installed (tree-sitter-go available)."""
    try:
        import tree_sitter  # noqa: F401
        import tree_sitter_go  # noqa: F401
        return True
    except ImportError:
        return False


def _classify_explicit_unsupported(
    explicit_files: list[Path], target: Path
) -> list[tuple[str, str]]:
    """Classify unsupported files from an explicit file list (no tree walk).

    Used by --changed-only to populate unsupported_files without rglobbing.
    Each file's suffix is checked against _UNSUPPORTED_SUFFIXES directly.
    """
    result: list[tuple[str, str]] = []
    ts_available = _is_typescript_extra_available()
    go_available = _is_go_extra_available()
    base = target if target.is_dir() else target.parent

    for f in explicit_files:
        if not f.exists():
            continue
        suffix = f.suffix.lower()
        if suffix not in _UNSUPPORTED_SUFFIXES:
            continue
        lang, extra = _UNSUPPORTED_SUFFIXES[suffix]
        # Skip Python — it's always supported
        if suffix == ".py":
            continue
        # If the extra is installed, TS/JS files ARE supported
        if extra == "typescript" and ts_available:
            continue
        if extra == "go" and go_available:
            continue
        # Compute relative path
        try:
            rel = str(f.relative_to(base))
        except ValueError:
            rel = str(f)
        result.append((rel, lang))
    return result


def _collect_unsupported_files(
    target: Path,
    include_globs: list[str] | None,
    exclude_globs: list[str] | None,
) -> list[tuple[str, str]]:
    """Collect recognised source files that have no analyser available.

    Returns a list of (relative_path, language) tuples. These are files the
    scanner knows are source code but cannot analyse — either because the
    language analyser is behind an extra that is not installed, or because
    the language is recognised but not yet supported.

    Reporting these separately from "scanned 0" is a safety fix: a user who
    sees "No findings. Scanned 0 file(s)" on a directory of .ts files reads
    it as clean, when in fact nothing was examined.
    """
    if target.is_file():
        suffix = target.suffix.lower()
        if suffix in _UNSUPPORTED_SUFFIXES:
            lang, extra = _UNSUPPORTED_SUFFIXES[suffix]
            if suffix == ".py":
                return []
            # If the extra is installed, these files ARE supported — don't report them.
            if extra == "typescript" and _is_typescript_extra_available():
                return []
            if extra == "go" and _is_go_extra_available():
                return []
            return [(target.name, lang)]
        return []

    # For directories, collect all files with unsupported suffixes
    unsupported: list[tuple[str, str]] = []
    ts_available = _is_typescript_extra_available()
    go_available = _is_go_extra_available()

    # Use the same exclude logic as _collect_files
    default_dir_excludes = [
        ".git/**", ".hg/**", ".svn/**",
        ".venv/**", "venv/**", "env/**", ".env/**",
        ".actenon-env/**", ".scan-env/**", ".scan-venv/**", ".tox/**",
        ".cache/**", ".pytest_cache/**",
        "node_modules/**", "bower_components/**",
        "__pycache__/**", "*.pyc",
        "build/**", "dist/**", "target/**",
        ".eggs/**", "*.egg-info/**",
        ".mypy_cache/**", ".ruff_cache/**",
        ".coverage/**", "htmlcov/**",
    ]

    exclude = list(exclude_globs or [])
    exclude.extend(default_dir_excludes)

    # Also apply TS test-file exclusions here so .test.ts files are not
    # reported as unsupported when the extra is absent.
    ts_test_excludes_for_unsupported = [
        "**/__tests__/**", "**/__mocks__/**",
        "**/*.test.ts", "**/*.test.tsx", "**/*.test.mts", "**/*.test.cts",
        "**/*.test.js", "**/*.test.jsx", "**/*.test.mjs", "**/*.test.cjs",
        "**/*.spec.ts", "**/*.spec.tsx", "**/*.spec.mts", "**/*.spec.cts",
        "**/*.spec.js", "**/*.spec.jsx", "**/*.spec.mjs", "**/*.spec.cjs",
        "**/*.bench.ts", "**/*.bench.js",
    ]
    if not any("test" in (g or "").lower() or "spec" in (g or "").lower() for g in (include_globs or [])):
        exclude.extend(ts_test_excludes_for_unsupported)

    for filepath in target.rglob("*"):
        if not filepath.is_file():
            continue
        suffix = filepath.suffix.lower()
        if suffix not in _UNSUPPORTED_SUFFIXES:
            continue

        lang, extra = _UNSUPPORTED_SUFFIXES[suffix]
        # Python is always supported
        if suffix == ".py":
            continue
        # If the extra is installed, TS/JS files ARE supported
        if extra == "typescript" and ts_available:
            continue
        if extra == "go" and go_available:
            continue

        rel = str(filepath.relative_to(target))
        # Check excludes
        excluded = False
        for pattern in exclude:
            if _glob_match(rel, pattern):
                excluded = True
                break
        if excluded:
            continue

        unsupported.append((rel, lang))

    return unsupported


def _glob_match(rel_path: str, pattern: str) -> bool:
    """Match a relative path against a glob pattern.

    Handles ** patterns (recursive) that fnmatch doesn't support natively.
    Also handles directory-prefix excludes like `.venv/**` (match anything
    under .venv/) and `**/tests/fixtures/**` (match anywhere in the tree).

    On Windows, ``Path.relative_to`` produces a ``WindowsPath`` whose
    ``str()`` form uses backslashes. We normalize to forward slashes here
    so glob patterns (which use ``/``) match consistently across platforms.
    """
    import fnmatch as _fnmatch

    # Normalize Windows backslashes to forward slashes. Without this, exclude
    # patterns like ``tests/fixtures/**`` fail to match ``tests\\fixtures\\x.py``
    # and Windows users get all the false positives the excludes were designed
    # to suppress.
    rel_path = rel_path.replace("\\", "/")

    # Normalize: **/*.py matches everything ending in .py
    if pattern == "**/*.py":
        return rel_path.endswith(".py")

    # Handle **/filename patterns — match the filename anywhere in the tree
    # e.g. **/test_*.py matches lib/tests/rag/test_csv_loader.py
    if pattern.startswith("**/") and not pattern.endswith("/**"):
        # Strip the **/ prefix and use fnmatch on the basename + full path
        file_pattern = pattern[3:]
        # Match against the full path (fnmatch * crosses /)
        if _fnmatch.fnmatch(rel_path, f"*/{file_pattern}") or _fnmatch.fnmatch(rel_path, file_pattern):
            return True
        # Also match against just the basename for deep paths
        basename = rel_path.split("/")[-1]
        if _fnmatch.fnmatch(basename, file_pattern):
            return True
        return False

    # Handle **/dir/** and **/dir/subdir/** patterns — match anywhere in the
    # tree under the named directory. Must be checked BEFORE the dir/** branch
    # because both end with /**.
    if pattern.startswith("**/") and pattern.endswith("/**"):
        middle = pattern[3:-3]  # strip **/ and /**
        parts = rel_path.split("/")
        # middle may be a multi-segment path like "tests/fixtures"
        middle_parts = middle.split("/")
        # Check if middle_parts appears as a contiguous subsequence in parts
        for i in range(len(parts) - len(middle_parts) + 1):
            if parts[i : i + len(middle_parts)] == middle_parts:
                return True
        return False

    # Handle dir/** patterns — match anything under that directory
    if pattern.endswith("/**"):
        prefix = pattern[:-3]  # strip the /**
        # Match if the path is inside the prefix directory
        parts = rel_path.split("/")
        for i, part in enumerate(parts[:-1]):  # don't match the last part (filename)
            if "/".join(parts[: i + 1]) == prefix:
                return True
        # Also match if the prefix itself appears as a path segment anywhere
        if prefix in rel_path.split("/"):
            return True
        return False

    # Convert ** to a wildcard that fnmatch can handle
    normalized_pattern = pattern.replace("**/", "")
    return _fnmatch.fnmatch(rel_path, normalized_pattern) or _fnmatch.fnmatch(rel_path, pattern)


def _compute_snippet_hash(source: str, line: int) -> str:
    """Compute a normalized hash of the code snippet for baseline matching.

    This is resilient to line-number drift — it hashes the line content
    + surrounding context, not the line number.
    """
    import hashlib
    lines = source.splitlines()
    # Use the target line + 1 line of context above (if available)
    start = max(0, line - 2)
    end = min(len(lines), line)
    snippet = "\n".join(lines[start:end])
    # Normalize whitespace
    normalized = re.sub(r"\s+", " ", snippet.strip())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _remediation_hint(category: str) -> str:
    """Provide remediation guidance with MULTIPLE routes (not Actenon-only).

    Each finding offers several remediation routes:
      1. Add an existing internal guard (if one exists but isn't recognised)
      2. Register the guard with Scan (so it's recognised in future scans)
      3. Use Actenon Kernel (proof verification at the edge)
      4. Use brokered Actenon protection (Permit + broker + adapter)
      5. Redesign the boundary (if the action shouldn't be reachable)
    """
    hints = {
        "payments": (
            "Guard this payment call before execution. Options: "
            "(1) add an existing internal authorization check, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel proof verification, "
            "(4) use brokered Actenon protection (Permit + adapter), "
            "(5) redesign the boundary if this action should not be agent-reachable."
        ),
        "data_destruction": (
            "Guard this destructive call before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection, "
            "(5) redesign the boundary."
        ),
        "deployment": (
            "Guard this deployment call before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection, "
            "(5) redesign the boundary."
        ),
        "access_control": (
            "Guard this access-control mutation before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection, "
            "(5) redesign the boundary."
        ),
        "communication": (
            "Guard this send-on-behalf call before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection, "
            "(5) redesign the boundary."
        ),
        "provider_sdk": (
            "Guard this provider SDK call before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection (adapter wraps the SDK), "
            "(5) redesign the boundary."
        ),
        "database_mutation": (
            "Guard this database mutation before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection, "
            "(5) redesign the boundary."
        ),
        "identity_change": (
            "Guard this identity/IAM mutation before execution. Options: "
            "(1) add an existing internal guard, "
            "(2) register it with scan --config, "
            "(3) use Actenon Kernel, "
            "(4) use brokered Actenon protection, "
            "(5) redesign the boundary."
        ),
    }
    return hints.get(category, (
        "Guard this action before execution. Options: "
        "(1) add an existing internal guard, "
        "(2) register it with scan --config, "
        "(3) use Actenon Kernel, "
        "(4) use brokered Actenon protection, "
        "(5) redesign the boundary."
    ))
