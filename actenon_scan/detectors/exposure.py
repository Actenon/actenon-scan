"""Is a reachable Python sink exposed by default, and is its argument the model's?

Three questions the engine asks after reachability:

- escalation_source_is_tool_handler: are the enclosing function's parameters
  model-supplied tool arguments? Only then may a parameter raise severity.
- readonly_gate_dominates: does a read-only check that is ON by default stop
  the sink from running?
- path_confined_to_root: is the file path proven to stay inside a configured
  root directory?

The last two move a sink from findings to the capability inventory
(GUARD_FOUND in `abom`). They must be proven from the source: when any step
is missing the finding stays, because a false negative is the worse error.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from actenon_scan.detectors.reachability import _find_enclosing_function, tool_helper_calls

# Signals that mean the sink's own function is the tool entry point.
_TOOL_HANDLER_SIGNALS = frozenset({
    "tool_decorator", "tool_wrapper", "tool_base_class_method", "tool_list_param",
    "tool_schema_dispatch", "action_dispatch", "dynamic_registration",
})
# Bases whose run() parameters come from orchestration code, not a tool call.
_WORKFLOW_STEP_BASES = frozenset({"Action", "AgentAction", "BaseAction"})


def _terminal_name(expr: ast.AST) -> str:
    if isinstance(expr, ast.Call):
        expr = expr.func
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return ""


def escalation_source_is_tool_handler(tree: ast.Module, line: int, reach) -> bool:
    signals = list(getattr(reach, "signals", None) or [])
    if not signals or signals[0] not in _TOOL_HANDLER_SIGNALS:
        return False
    if signals[0] != "tool_base_class_method":
        return True
    owners = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.ClassDef) and n.lineno <= line <= (n.end_lineno or n.lineno)
    ]
    if not owners:
        return True
    bases = {_terminal_name(b) for b in max(owners, key=lambda c: c.lineno).bases}
    return not (bases and bases <= _WORKFLOW_STEP_BASES)


def helper_param_escalates(tree: ast.Module, call, escalate_when, tool_methods: list[str]) -> bool:
    """Whether a helper's sink keeps its raised severity.

    Only the helper parameters its tool method fills with a model-supplied
    value count. ``self._run(command, ["/bin/bash"], ".sh")`` makes the first
    parameter the model's; the other two are constants.
    """
    from actenon_scan.detectors.sinks import _check_escalate, _derives, _FlowEnv, _param_derived_names

    if not isinstance(call, ast.Call) or not escalate_when:
        return False
    func = _find_enclosing_function(tree, call.lineno)
    if func is None:
        return False
    env = _FlowEnv(tree)
    params = [a.arg for a in (*func.args.posonlyargs, *func.args.args)][1:]
    seeds: set[str] = set()
    for entry, site in tool_helper_calls(tree, func, tool_methods):
        derived = _param_derived_names(entry, env)
        if any(isinstance(a, ast.Starred) for a in site.args) or any(k.arg is None for k in site.keywords):
            return True  # which parameters are filled cannot be told
        seeds |= {p for p, a in zip(params, site.args) if _derives(a, derived, env)}
        seeds |= {k.arg for k in site.keywords if _derives(k.value, derived, env)}
    return bool(seeds) and _check_escalate(call, escalate_when, func, env, seeds=seeds)


def _dominating_statements(func: ast.AST, node: ast.AST, parent_map) -> list[ast.stmt]:
    """Statements that always run before ``node``: earlier siblings on its path to ``func``."""
    out: list[ast.stmt] = []
    cur = node
    while cur is not None and cur is not func:
        parent = parent_map.get(id(cur))
        if parent is None:
            return []
        for field in ("body", "orelse", "finalbody"):
            block = getattr(parent, field, None)
            if isinstance(block, list) and any(s is cur for s in block):
                out.extend(block[: next(i for i, s in enumerate(block) if s is cur)])
        cur = parent
    return out


def _is_exit_if(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.If) and not stmt.orelse
        and isinstance(stmt.body[-1], (ast.Raise, ast.Return))
    )


# --- read-only by default ---------------------------------------------------

_READONLY_NAME = re.compile(r"^_*(is_)?read_?only(_mode)?$", re.IGNORECASE)
_WRITE_OPT_IN_NAME = re.compile(r"^_*(is_)?(allow(ed)?_?writes?|writes?_(enabled|allowed)|enable_?writes?)$", re.IGNORECASE)


def _is_readonly_test(test: ast.AST) -> bool:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return bool(_WRITE_OPT_IN_NAME.match(_terminal_name(test.operand)))
    return bool(_READONLY_NAME.match(_terminal_name(test)))


def _flag_evidence(tree: ast.Module) -> tuple[bool, bool, bool]:
    """(opt-in write flag, opt-in read-only flag, read-only default True) in one module."""
    write_opt_in = readonly_opt_in = default_on = False
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and _terminal_name(n) in ("add_argument", "option"):
            if any(kw.arg in ("action", "is_flag") and getattr(kw.value, "value", None) in ("store_true", True)
                   for kw in n.keywords):
                for a in n.args:
                    if isinstance(a, ast.Constant) and isinstance(a.value, str):
                        flag = a.value.lstrip("-").replace("-", "_")
                        write_opt_in |= bool(_WRITE_OPT_IN_NAME.match(flag))
                        readonly_opt_in |= bool(_READONLY_NAME.match(flag))
        elif isinstance(n, (ast.Module, ast.ClassDef)):
            for st in n.body:
                targets = st.targets if isinstance(st, ast.Assign) else (
                    [st.target] if isinstance(st, ast.AnnAssign) else [])
                val = getattr(st, "value", None)
                if isinstance(val, ast.Constant):
                    for t in targets:
                        name = _terminal_name(t)
                        default_on |= val.value is True and bool(_READONLY_NAME.match(name))
                        default_on |= val.value is False and bool(_WRITE_OPT_IN_NAME.match(name))
    return write_opt_in, readonly_opt_in, default_on


_default_cache: dict[tuple, bool] = {}


def _package_defaults_readonly(filepath) -> bool:
    """Whether the modules beside ``filepath`` start read-only unless told otherwise.

    An opt-in write flag proves it. An opt-in read-only flag disproves it:
    the server then starts writable whatever a class attribute says.
    """
    files = sorted(Path(filepath).parent.glob("*.py"))
    try:
        key = tuple((str(f), (st := f.stat()).st_mtime_ns, st.st_size) for f in files)
    except OSError:
        return False
    if key not in _default_cache:
        write_opt_in = readonly_opt_in = default_on = False
        for f in files:
            try:
                a, b, c = _flag_evidence(ast.parse(f.read_text(encoding="utf-8", errors="replace")))
            except (OSError, SyntaxError, ValueError):
                continue
            write_opt_in |= a
            readonly_opt_in |= b
            default_on |= c
        _default_cache[key] = write_opt_in or (default_on and not readonly_opt_in)
    return _default_cache[key]


def readonly_gate_dominates(tree: ast.Module, line: int, parent_map, filepath) -> tuple[str, bool]:
    """(why the sink cannot run in the default configuration or "", sibling files were read).

    The second value tells the engine not to cache this file's result: it
    depends on files the content-hash cache key does not cover.
    """
    func = _find_enclosing_function(tree, line)
    if func is None or not parent_map:
        return "", False
    stmts = [n for n in ast.walk(func)
             if isinstance(n, ast.stmt) and n is not func and n.lineno <= line <= (n.end_lineno or n.lineno)]
    if not stmts:
        return "", False
    for st in _dominating_statements(func, max(stmts, key=lambda n: n.lineno), parent_map):
        if _is_exit_if(st) and _is_readonly_test(st.test):
            if not _package_defaults_readonly(filepath):
                return "", True
            return (f"read-only by default: `{ast.unparse(st.test)[:60]}` at line {st.lineno} exits "
                    "before this call unless writes are switched on"), True
    return "", False


# --- confined to a configured root -----------------------------------------

def path_confined_to_root(tree: ast.Module, call: ast.AST | None, parent_map) -> str:
    """Why the call's path cannot leave a configured root, or "".

    Proven only when, in the same function, the path is a local bound once to
    a ``.resolve()`` / ``os.path.realpath()`` result (symlinks followed) and a
    dominating ``if not path.is_relative_to(ROOT): raise|return`` checks it,
    where ROOT is ``self.<attr>`` or an UPPER_CASE module constant.
    """
    if not isinstance(call, ast.Call) or not parent_map:
        return ""
    func = _find_enclosing_function(tree, call.lineno)
    if func is None:
        return ""
    if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) \
            and call.func.attr in ("unlink", "rmdir", "write_text", "write_bytes", "chmod"):
        paths: list[ast.AST] = [call.func.value]
    elif _terminal_name(call) in ("rename", "replace", "move", "copy", "copy2", "copyfile", "symlink"):
        paths = list(call.args[:2])
    else:
        paths = list(call.args[:1])
    if not paths or not all(isinstance(p, ast.Name) for p in paths):
        return ""
    binds: dict[str, list] = {}
    for n in ast.walk(func):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            binds.setdefault(n.id, []).append(parent_map.get(id(n)))
    checked = {}
    for st in _dominating_statements(func, call, parent_map):
        if not _is_exit_if(st) or not isinstance(st.test, ast.UnaryOp) or not isinstance(st.test.op, ast.Not):
            continue
        t = st.test.operand
        if isinstance(t, ast.Call) and isinstance(t.func, ast.Attribute) and t.func.attr == "is_relative_to" \
                and isinstance(t.func.value, ast.Name) and len(t.args) == 1:
            root = t.args[0]
            configured = (isinstance(root, ast.Attribute) and isinstance(root.value, ast.Name)
                          and root.value.id in ("self", "cls")) or (
                              isinstance(root, ast.Name) and root.id.isupper())
            if configured:
                checked[t.func.value.id] = (st.lineno, ast.unparse(root))
    for p in paths:
        b = binds.get(p.id, [])
        if len(b) != 1 or not isinstance(b[0], ast.Assign) or p.id not in checked:
            return ""
        if _terminal_name(b[0].value) not in ("resolve", "realpath"):
            return ""
    line, root = checked[paths[0].id]
    return f"path is resolved and checked to stay inside `{root}` at line {line}"
