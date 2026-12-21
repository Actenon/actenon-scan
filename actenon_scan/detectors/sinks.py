"""Sink detector — finds calls to consequential/irreversible operations."""

from __future__ import annotations

import ast
import re
from typing import Any
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from actenon_scan.rules.loader import SinkRule


@dataclass
class SinkFinding:
    rule_id: str
    category: str
    severity: str
    description: str
    line: int
    col: int
    call_text: str
    suppressed: bool = False
    suppression_reason: str = ""
    tier: str = "production"
    # Set when severity was raised by an escalate_when of type
    # "derives_from_param": the engine keeps the escalation only when the
    # enclosing function is an actual tool handler (see engine.py).
    escalated_by: str = ""
    base_severity: str = ""
    # The rule's escalate_when, so the engine can repeat the check for a
    # helper with only the parameters its tool method passes on.
    escalate_when: dict[str, Any] | None = None


def detect_sinks(
    tree: ast.Module,
    filepath: str,
    rules: list[SinkRule],
    *,
    parent_map: dict[int, ast.AST] | None = None,
) -> list[SinkFinding]:
    """Walk the AST and find all sink calls matching the rules.

    SQL string patterns (type=string_pattern) are only matched on string
    literals that are arguments to execute(), cursor(), or commit() calls,
    or assigned to a variable named 'query'/'sql'/'statement'.
    """
    findings: list[SinkFinding] = []

    # Sort rules by priority (lower = evaluated first) so that more specific
    # rules (qualified_call, priority 10) are checked before less specific
    # rules (attr_call, priority 20). This ensures session.delete(url) matches
    # NET-EGRESS (qualified, priority 10) before DATA-DELETE-OBJ (priority 20).
    sorted_rules = sorted(rules, key=lambda r: r.priority)

    # Build a simple variable-type map from assignments like:
    #   p = Path(...)       → p maps to "Path"
    #   session = Session() → session maps to "Session"
    # This lets us match p.unlink() against the "Path" module pattern.
    var_types = _build_var_type_map(tree)

    # Build receiver-origin support maps (Work Order 1, Part 1 + Part 2):
    #   self_attr_origins — maps self.<attr> to constructor names for
    #                       `self.github = Github(...)` patterns.
    #   import_aliases    — maps `import psycopg2 as pg` so origin chains
    #                       can be normalised to canonical module names.
    #   origin_cache      — per-file memoisation of _resolve_receiver_origin
    #                       results, keyed by id(receiver_node). The maps
    #                       above are per-file, so the cache must be too.
    self_attr_origins = _build_self_attr_origins(tree)
    import_aliases = _build_import_aliases(tree)
    origin_cache: dict[int, ReceiverOrigin | None] = {}

    # Build a parent-pointer map so we can find the enclosing function
    # for any node (needed for arg_is_tainted escalation and declarative
    # guard detection).
    # Profiling showed this identical map was built twice per file — once
    # here and once in the engine — costing ~12% of a langchain scan.
    # Callers that already have one pass it in.
    if parent_map is None:
        parent_map = _build_parent_map(tree)

    env = _FlowEnv(tree)
    http_names: _HttpBindings | None = None

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for rule in sorted_rules:
                generic = rule.match.get("http_receiver_for")
                if generic and _generic_receiver(node, generic):
                    if http_names is None:
                        http_names = _HttpBindings(tree)
                    if not http_names.is_http_call(node):
                        continue
                if _match_call(
                    node, rule, var_types,
                    self_attr_origins=self_attr_origins,
                    import_aliases=import_aliases,
                    origin_cache=origin_cache,
                ):
                    # Removing a temp file this same function created (e.g.
                    # `with tempfile.NamedTemporaryFile(...) as t: p = t.name`
                    # ... `os.unlink(p)`) leaves no net change: not a
                    # consequential deletion, so no finding for this call.
                    if rule.category == "data_destruction" and _deletes_own_temp_file(node, parent_map):
                        break
                    severity = rule.severity
                    escalated_by = ""
                    # Check for escalation: if the rule has an escalate_when
                    # block and the condition matches, upgrade severity.
                    if rule.escalate_when:
                        enclosing_func = _find_enclosing_function_with_parents(node, parent_map)
                        if _check_escalate(node, rule.escalate_when, enclosing_func, env):
                            severity = rule.escalate_when.get("severity", "high")
                            escalated_by = rule.escalate_when.get("type", "")

                    findings.append(SinkFinding(
                        rule_id=rule.id,
                        category=rule.category,
                        severity=severity,
                        description=rule.description,
                        line=node.lineno,
                        col=node.col_offset,
                        call_text=_call_to_text(node),
                        escalated_by=escalated_by,
                        base_severity=rule.severity,
                        escalate_when=rule.escalate_when,
                    ))
                    break  # one finding per call

            # Check if this is a cursor.execute("DELETE FROM ...") call
            for rule in sorted_rules:
                mt = rule.match.get("type", "")
                if mt in ("sql_execute_pattern", "sql_fstring_pattern"):
                    if _is_sql_execute_call(
                        node, rule,
                        parent_map=parent_map,
                        env=env,
                        var_types=var_types,
                        self_attr_origins=self_attr_origins,
                        import_aliases=import_aliases,
                        origin_cache=origin_cache,
                    ):
                        findings.append(SinkFinding(
                            rule_id=rule.id,
                            category=rule.category,
                            severity=rule.severity,
                            description=rule.description,
                            line=node.lineno,
                            col=node.col_offset,
                            call_text=_call_to_text(node),
                        ))
                        break

            # Check if this is an open(path, "w") / open(path, mode="w") call
            for rule in sorted_rules:
                if rule.match.get("type") == "open_write":
                    if _is_open_write_call(node):
                        severity = rule.severity
                        escalated_by = ""
                        if rule.escalate_when:
                            enclosing_func = _find_enclosing_function_with_parents(node, parent_map)
                            if _check_escalate(node, rule.escalate_when, enclosing_func, env):
                                severity = rule.escalate_when.get("severity", "high")
                                escalated_by = rule.escalate_when.get("type", "")
                        findings.append(SinkFinding(
                            rule_id=rule.id,
                            category=rule.category,
                            severity=severity,
                            description=rule.description,
                            line=node.lineno,
                            col=node.col_offset,
                            call_text=_call_to_text(node),
                            escalated_by=escalated_by,
                            base_severity=rule.severity,
                            escalate_when=rule.escalate_when,
                        ))
                        break

        # Only match raw string_pattern on strings assigned to query-like vars
        elif isinstance(node, ast.Assign):
            for rule in sorted_rules:
                if rule.match.get("type") == "string_pattern":
                    # Check if target is a query-like variable name
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id.lower() in (
                            "query", "sql", "statement", "command", "stmt"
                        ):
                            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                                for pattern in rule.match.get("patterns", []):
                                    if re.search(pattern, node.value.value, re.IGNORECASE):
                                        findings.append(SinkFinding(
                                            rule_id=rule.id,
                                            category=rule.category,
                                            severity=rule.severity,
                                            description=rule.description,
                                            line=node.lineno,
                                            col=node.col_offset,
                                            call_text=repr(node.value.value[:80]),
                                        ))
                                        break

    return findings


def _build_parent_map(tree: ast.Module) -> dict[int, ast.AST]:
    """Build a map from node id() to parent node, for walking up the tree."""
    parent_map: dict[int, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_map[id(child)] = parent
    return parent_map


def _find_enclosing_function_with_parents(
    node: ast.AST, parent_map: dict[int, ast.AST]
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    """Walk up the parent chain to find the enclosing function."""
    current = node
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
        current = parent_map.get(id(current))
    return None


def _check_escalate(
    node: ast.Call,
    escalate: dict[str, Any],
    enclosing_func: ast.FunctionDef | ast.AsyncFunctionDef | None,
    env: "_FlowEnv | None" = None,
    seeds: set[str] | None = None,
) -> bool:
    """Check if the escalate_when condition is met.

    Currently supports:
      - type="arg_is_tainted": checks if the argument at the specified
        position or keyword derives from a parameter of the enclosing function.
      - type="derives_from_param": the same question, but following the value
        through the function: local assignments, loop targets, `with ... as`,
        and calls that take a tainted argument. ``receiver: true`` also checks
        the call's receiver (``Path(p).unlink()``); ``any_arg: true`` checks
        every argument. Hash digests (``.hexdigest()``, ``.digest()``) and
        ``len``/``int``/``float``/``bool`` end the flow.
    """
    if enclosing_func is None:
        return False

    esc_type = escalate.get("type", "")
    if esc_type == "derives_from_param":
        tainted = _param_derived_names(enclosing_func, env, seeds=seeds)
        if not tainted:
            return False
        candidates: list[ast.expr] = []
        if escalate.get("receiver") and isinstance(node.func, ast.Attribute):
            candidates.append(node.func.value)
        content_call = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in set(escalate.get("content_methods", []))
        )
        if content_call:
            # Path.write_text(data): the argument is file content, not the
            # target. Only the receiver (the path) can make the write HIGH.
            pass
        elif escalate.get("any_arg"):
            candidates.extend(node.args)
            candidates.extend(kw.value for kw in node.keywords)
        else:
            positions = escalate.get("arg_positions", [])
            candidates.extend(node.args[i] for i in positions if i < len(node.args))
            keywords = set(escalate.get("arg_keywords", []))
            candidates.extend(kw.value for kw in node.keywords if kw.arg in keywords)
        return any(_derives(c, tainted, env) for c in candidates)
    if esc_type == "arg_is_tainted":
        arg_positions = escalate.get("arg_positions", [])
        arg_keywords = escalate.get("arg_keywords", [])

        # Collect parameter names of the enclosing function
        param_names = set()
        for arg in enclosing_func.args.args:
            param_names.add(arg.arg)
        for arg in enclosing_func.args.posonlyargs:
            param_names.add(arg.arg)
        for arg in enclosing_func.args.kwonlyargs:
            param_names.add(arg.arg)
        if enclosing_func.args.vararg:
            param_names.add(enclosing_func.args.vararg.arg)
        if enclosing_func.args.kwarg:
            param_names.add(enclosing_func.args.kwarg.arg)
        # The method receiver is not caller input. Counting it made every
        # `self.<attr>` argument tainted (`requests.post(self.search_url, ...)`
        # escalated to HIGH), which _is_tainted's contract says it is not.
        param_names -= {"self", "cls"}

        # Check positional args
        for pos in arg_positions:
            if pos < len(node.args):
                if _is_tainted(node.args[pos], param_names):
                    return True

        # Check keyword args
        for kw in node.keywords:
            if kw.arg in arg_keywords:
                if _is_tainted(kw.value, param_names):
                    return True

    return False


# tempfile functions that create a new, uniquely named file or directory.
# gettempdir() is deliberately absent: joining it with another value can name
# any existing file in the temp directory.
_TEMPFILE_CREATORS = frozenset({
    "mkstemp", "mkdtemp", "mktemp", "NamedTemporaryFile", "TemporaryFile",
    "SpooledTemporaryFile", "TemporaryDirectory",
})


def _is_tempfile_call(node: ast.AST) -> bool:
    """`tempfile.<creator>(...)`, or `tempfile.<creator>(...)[i]` (mkstemp's path)."""
    if isinstance(node, ast.Subscript):
        node = node.value
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _TEMPFILE_CREATORS
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "tempfile"
    )


def _deletes_own_temp_file(call: ast.Call, parent_map: dict[int, ast.AST]) -> bool:
    """Whether a deletion's target is a temp file the enclosing function created.

    The target is the first argument, or the receiver for `Path(x).unlink()`
    style calls. It qualifies only when it is a local name whose every binding
    in the function is a tempfile creator (directly, unpacked from mkstemp, or
    the `.name` of a temp-file object bound in the same function). Parameters
    and any other binding disqualify it.
    """
    func = _find_enclosing_function_with_parents(call, parent_map)
    if func is None:
        return False
    target: ast.AST | None = call.args[0] if call.args else None
    if target is None and isinstance(call.func, ast.Attribute):
        recv = call.func.value
        if isinstance(recv, ast.Call) and recv.args:  # Path(x).unlink()
            target = recv.args[0]
        else:
            target = recv
    if not isinstance(target, ast.Name):
        return False
    a = func.args
    params = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
    if target.id in params:
        return False

    temp_objects: set[str] = set()  # names bound to a temp-file object
    temp_paths: dict[str, bool] = {}  # name -> every binding so far is a temp path

    def bind(name: str, is_temp_path: bool) -> None:
        temp_paths[name] = temp_paths.get(name, True) and is_temp_path

    nodes = list(_function_body_nodes(func))
    for n in nodes:  # temp-file objects first: `with tempfile.X() as t`, `t = tempfile.X()`
        if isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if isinstance(item.optional_vars, ast.Name) and _is_tempfile_call(item.context_expr):
                    temp_objects.add(item.optional_vars.id)
        elif isinstance(n, ast.Assign) and _is_tempfile_call(n.value):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    temp_objects.add(t.id)
    for n in nodes:
        if isinstance(n, ast.Assign):
            v = n.value
            is_temp = _is_tempfile_call(v) or (
                isinstance(v, ast.Attribute) and v.attr == "name"
                and isinstance(v.value, ast.Name) and v.value.id in temp_objects
            )
            for t in n.targets:
                if isinstance(t, ast.Tuple) and isinstance(v, ast.Call) and _is_tempfile_call(v):
                    # fd, path = tempfile.mkstemp(): the last element is the path
                    names = _target_names(t)
                    for nm in names[:-1]:
                        bind(nm, False)
                    if names:
                        bind(names[-1], True)
                else:
                    for nm in _target_names(t):
                        bind(nm, is_temp)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.For, ast.AsyncFor)):
            for nm in _target_names(n.target):
                bind(nm, False)
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is not None:
                    is_temp_dir = (
                        isinstance(item.context_expr, ast.Call)
                        and isinstance(item.context_expr.func, ast.Attribute)
                        and item.context_expr.func.attr == "TemporaryDirectory"
                        and _is_tempfile_call(item.context_expr)
                    )
                    for nm in _target_names(item.optional_vars):
                        bind(nm, is_temp_dir)
    return temp_paths.get(target.id, False)


# Calls whose result carries no caller-chosen text: a digest is a fixed
# alphabet, and a number or a length cannot name a path or a command.
_FLOW_SANITISING_METHODS = frozenset({"hexdigest", "digest"})
_FLOW_SANITISING_FUNCS = frozenset({"len", "int", "float", "bool"})


# ---------------------------------------------------------------------------
# HTTP receivers
# ---------------------------------------------------------------------------
# `client.delete(...)` is an HTTP request only when `client` is an HTTP
# client. Cache, queue and database clients share the verbs.

_HTTP_LIBRARIES = frozenset({"httpx", "requests", "aiohttp", "urllib3", "httpcore", "niquests", "requests_oauthlib", "authlib"})
_HTTP_ONLY_KEYWORDS = frozenset({"json", "headers", "params", "cookies", "files", "allow_redirects", "follow_redirects"})
_URL_WORDS = frozenset({"url", "uri", "endpoint"})


def _generic_receiver(node: ast.Call, names: list[str]) -> bool:
    """``client.post(...)`` / ``self.client.post(...)``: matched by variable name only."""
    if not isinstance(node.func, ast.Attribute):
        return False
    recv = node.func.value
    last = recv.attr if isinstance(recv, ast.Attribute) else recv.id if isinstance(recv, ast.Name) else ""
    return last in names


class _HttpBindings:
    """Which receivers in a module are HTTP clients, from imports, bindings and annotations."""

    def __init__(self, tree: ast.Module) -> None:
        self.modules: dict[str, str] = {}
        self.bound: dict[str, list[ast.AST]] = {}
        self._known: dict[str, bool] = {}
        self.functions = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.modules[a.asname or a.name.split(".")[0]] = a.name.split(".")[0]
            elif isinstance(n, ast.ImportFrom) and n.module:
                for a in n.names:
                    self.modules[a.asname or a.name] = n.module.split(".")[0]
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    self._bind(t, n.value)
            elif isinstance(n, ast.AnnAssign):
                self._bind(n.target, n.annotation)
                if n.value is not None:
                    self._bind(n.target, n.value)
            elif isinstance(n, ast.arg) and n.annotation is not None:
                self.bound.setdefault(n.arg, []).append(n.annotation)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                self._bind(n.optional_vars, n.context_expr)

    def _bind(self, target: ast.AST, value: ast.AST) -> None:
        name = target.id if isinstance(target, ast.Name) else target.attr if isinstance(target, ast.Attribute) else ""
        if name:
            self.bound.setdefault(name, []).append(value)

    def _name_is_http(self, name: str) -> bool:
        """Resolved once per name; a cycle counts as no evidence."""
        if name not in self._known:
            self._known[name] = False
            self._known[name] = self.modules.get(name) in _HTTP_LIBRARIES or any(
                self._is_http_value(v) for v in self.bound.get(name, []))
        return self._known[name]

    def _is_http_value(self, node: ast.AST | None) -> bool:
        """Whether the expression (or annotation) itself is an HTTP client. Arguments do not count."""
        if node is None:
            return False
        if isinstance(node, ast.Await):
            return self._is_http_value(node.value)
        if isinstance(node, ast.Constant):  # string annotation
            return isinstance(node.value, str) and re.split(r"[.\[ |]", node.value)[0] in _HTTP_LIBRARIES
        if isinstance(node, ast.Name):
            return self._name_is_http(node.id)
        if isinstance(node, ast.Attribute):
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in ("self", "cls"):
                return self._name_is_http(node.attr)
            return self._is_http_value(root)
        if isinstance(node, ast.Call):
            name = _get_call_name(node).rsplit(".", 1)[-1]
            fn = self.functions.get(name)
            if fn is not None:
                key = f"{name}()"
                if key not in self._known:
                    self._known[key] = False
                    self._known[key] = self._is_http_value(fn.returns) or any(
                        self._is_http_value(r.value) for r in ast.walk(fn) if isinstance(r, (ast.Return, ast.Yield)))
                if self._known[key]:
                    return True
            return self._is_http_value(node.func)
        if isinstance(node, ast.Subscript):  # Optional[httpx.Client], AsyncIterator[ClientSession]
            return self._is_http_value(node.value) or self._is_http_value(node.slice)
        if isinstance(node, (ast.BinOp, ast.BoolOp, ast.IfExp, ast.Tuple)):
            return any(self._is_http_value(c) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr))
        return False

    def is_http_call(self, node: ast.Call) -> bool:
        recv = node.func.value
        name = recv.attr if isinstance(recv, ast.Attribute) else recv.id
        if self._name_is_http(name):
            return True
        # Receiver built elsewhere: the call itself must be shaped like HTTP.
        if any(k.arg in _HTTP_ONLY_KEYWORDS or k.arg in _URL_WORDS for k in node.keywords):
            return True
        first = node.args[0] if node.args else None
        if isinstance(first, ast.JoinedStr) and first.values:
            first = first.values[0] if isinstance(first.values[0], ast.Constant) else (
                getattr(first.values[0], "value", None))
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return first.value.startswith(("http://", "https://", "/"))
        ident = first.attr if isinstance(first, ast.Attribute) else first.id if isinstance(first, ast.Name) else ""
        return bool(_identifier_tokens(ident) & _URL_WORDS)


class _FlowEnv:
    """What a module lets the flow check see through: its own functions, one level."""

    def __init__(self, tree: ast.Module) -> None:
        defs: dict[str, list] = {}
        self.guess_extension: set[str] = set()
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(n.name, []).append(n)
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom) and n.module == "mimetypes":
                self.guess_extension |= {a.asname or a.name for a in n.names if a.name == "guess_extension"}
            elif isinstance(n, ast.Import):
                self.guess_extension |= {
                    f"{a.asname or a.name}.guess_extension" for a in n.names if a.name == "mimetypes"}
        # A name rebound at module level is not provably this function.
        rebound = {t for n in tree.body if isinstance(n, ast.Assign) for x in n.targets for t in _target_names(x)}
        self.functions = {k: v[0] for k, v in defs.items() if len(v) == 1 and k not in rebound}


def _call_result_derives(fn, call: ast.Call, tainted: set[str], env: "_FlowEnv") -> bool:
    """Whether a same-module helper's return value carries a derived argument.

    One level only: inside the helper every further call propagates.
    """
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return True
    a = fn.args
    positional = [x.arg for x in (*a.posonlyargs, *a.args)]
    seeds: set[str] = set()
    for i, arg in enumerate(call.args):
        if _derives(arg, tainted, env):
            seeds.add(positional[i] if i < len(positional) else (a.vararg.arg if a.vararg else ""))
    for kw in call.keywords:
        if _derives(kw.value, tainted, env):
            seeds.add(kw.arg if kw.arg in {*positional, *(x.arg for x in a.kwonlyargs)}
                      else (a.kwarg.arg if a.kwarg else ""))
    if "" in seeds:
        return True
    if not seeds:
        return False
    # Only a proof ends the flow, so anything not modelled counts as a leak:
    # closures and generators, and values stored by mutation
    # (parts.append(x), d[k] = x, obj.a = x, fill(buf, x)).
    if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                          ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal))
           for b in fn.body for n in ast.walk(b)):
        return True
    names = _param_derived_names(fn, seeds=seeds)
    body = list(_function_body_nodes(fn))
    while True:
        stored: set[str] = set()
        for n in body:
            if isinstance(n, ast.Call) and _derives(n, names):
                for x in (n.func.value if isinstance(n.func, ast.Attribute) else None,
                          *n.args, *(k.value for k in n.keywords)):
                    if isinstance(x, ast.Name):
                        stored.add(x.id)
            elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and n.value is not None:
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                if _derives(n.value, names) or any(
                        isinstance(t, ast.Subscript) and _derives(t.slice, names) for t in targets):
                    for t in targets:
                        while isinstance(t, (ast.Subscript, ast.Attribute)):
                            t = t.value
                        stored.update(_target_names(t))
        if stored <= names:
            break
        names = _param_derived_names(fn, seeds=seeds, extra=names | stored)
    for n in body:
        if isinstance(n, ast.Return) and n.value is not None and _derives(n.value, names):
            return True
    return False


def _derives(node: ast.AST, tainted: set[str], env: "_FlowEnv | None" = None) -> bool:
    """Whether an expression's value can carry a name in ``tainted``."""
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.Constant):
        return False
    if isinstance(node, (ast.Lambda, ast.Compare)) or (
            isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)):
        return False
    if isinstance(node, ast.IfExp):  # the condition picks a branch, it is not in the value
        return _derives(node.body, tainted, env) or _derives(node.orelse, tainted, env)
    if isinstance(node, ast.Attribute):
        # self.attr and module.attr are not followed (as in _is_tainted);
        # param.attr is.
        root = node.value
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name):
            return root.id in tainted
        # requests.get(url).headers, items[i].path: as derived as their source.
        return _derives(root, tainted, env)
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _FLOW_SANITISING_METHODS:
            return False
        if _is_tempfile_call(node):
            # A tempfile creator returns a fresh, uniquely named path; a
            # suffix or prefix cannot move it (creation fails if they try).
            # Only the directory it is created in can be steered.
            dir_args = [kw.value for kw in node.keywords if kw.arg == "dir"]
            if func.attr == "mkstemp" or func.attr == "mkdtemp":
                dir_args += node.args[2:3]
            return any(_derives(a, tainted, env) for a in dir_args)
        if isinstance(func, ast.Name) and func.id in _FLOW_SANITISING_FUNCS:
            return False
        if env is not None:
            # mimetypes.guess_extension returns an entry of a fixed table or
            # None, never text from its argument. This is the only library
            # call that ends the flow; response headers and bodies do not.
            if _get_call_name(node) in env.guess_extension:
                return False
            if isinstance(func, ast.Name) and func.id in env.functions:
                return _call_result_derives(env.functions[func.id], node, tainted, env)
        if isinstance(func, ast.Attribute) and _derives(func.value, tainted, env):
            return True
        return any(_derives(a, tainted, env) for a in node.args) or any(
            _derives(kw.value, tainted, env) for kw in node.keywords
        )
    return any(_derives(child, tainted, env) for child in ast.iter_child_nodes(node))


def _target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for elt in target.elts for n in _target_names(elt)]
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _function_body_nodes(func: ast.FunctionDef | ast.AsyncFunctionDef):
    """Nodes of a function body, not descending into nested defs or classes."""
    stack = list(func.body)
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                stack.append(child)


def _param_derived_names(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    env: "_FlowEnv | None" = None,
    *,
    seeds: set[str] | None = None,
    extra: set[str] | None = None,
) -> set[str]:
    """Local names whose value derives from a parameter of ``func`` (``self``/``cls`` excluded).

    ``seeds`` limits the starting parameters, for a helper whose caller passes
    model-supplied values to only some of them.
    """
    a = func.args
    tainted = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)} - {"self", "cls"}
    if a.vararg:
        tainted.add(a.vararg.arg)
    if a.kwarg:
        tainted.add(a.kwarg.arg)
    if seeds is not None:
        tainted &= seeds
    tainted |= extra or set()
    if not tainted:
        return tainted
    flows: list[tuple[list[str], ast.AST]] = []
    for node in _function_body_nodes(func):
        if isinstance(node, ast.Assign):
            names = [n for t in node.targets for n in _target_names(t)]
            flows.append((names, node.value))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            flows.append((_target_names(node.target), node.value))
        elif isinstance(node, ast.NamedExpr):
            flows.append((_target_names(node.target), node.value))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            flows.append((_target_names(node.target), node.iter))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    flows.append((_target_names(item.optional_vars), item.context_expr))
    changed = True
    while changed:
        changed = False
        for names, value in flows:
            new = [n for n in names if n not in tainted]
            if new and _derives(value, tainted, env):
                tainted.update(new)
                changed = True
    return tainted


def _is_tainted(node: ast.expr, param_names: set[str]) -> bool:
    """Check if an AST expression is tainted (derives from a function parameter).

    Tainted:
      - A Name node matching a parameter: url, host, etc.
      - An f-string containing a parameter: f"https://{host}/api"
      - A BinOp string concat containing a parameter: "https://" + host
      - An attribute access rooted at a parameter: req.url
      - A method call on a parameter: url.strip()
      - A Tuple/List containing a tainted element: (run_id,), [query]
      - A Dict containing a tainted value: {"query": query}

    Not tainted:
      - String literals: "https://api.vendor.com/..."
      - Module-level constants (Name nodes not in param_names)
      - self.attr (unless self is a param AND attr is tainted — rare)
      - Tuples/Dicts/Lists of constants: (5, 'hello'), {"k": "v"}
    """
    if isinstance(node, ast.Name):
        return node.id in param_names

    if isinstance(node, ast.JoinedStr):
        # f-string — check all interpolated values
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                if _is_tainted(val.value, param_names):
                    return True
        return False

    if isinstance(node, ast.BinOp):
        return _is_tainted(node.left, param_names) or _is_tainted(node.right, param_names)

    if isinstance(node, ast.Attribute):
        # e.g., req.url — check if the root is a parameter
        root = node
        while isinstance(root.value, ast.Attribute):
            root = root.value
        if isinstance(root.value, ast.Name):
            return root.value.id in param_names
        return False

    if isinstance(node, ast.Call):
        # Method call on a parameter: url.strip(), url.replace(...)
        if isinstance(node.func, ast.Attribute):
            return _is_tainted(node.func.value, param_names)
        return False

    # Phase 4: container propagation — check inside Tuples, Lists, Dicts
    # This is the fix for the DeepAgents precision failures where taint
    # inside (run_id,) or {"query": query} was invisible.
    if isinstance(node, (ast.Tuple, ast.List)):
        return any(_is_tainted(elt, param_names) for elt in node.elts)

    if isinstance(node, ast.Dict):
        # Check values (keys are typically constants — checking values
        # catches {"query": query, "api_key": "secret"})
        return any(_is_tainted(v, param_names) for v in node.values)

    if isinstance(node, ast.Starred):
        # *args expansion — check the starred value
        return _is_tainted(node.value, param_names)

    return False


def _build_var_type_map(tree: ast.Module) -> dict[str, str]:
    """Build a map of variable names to their inferred type names.

    Handles:
        p = Path(...)              → {"p": "Path"}
        session = Session()        → {"session": "Session"}
        client = boto3.client("s3") → {"client": "s3"}  (factory-call pattern)
        client = boto3.client("secretsmanager") → {"client": "secretsmanager"}

    This is NOT full type inference — it only catches direct constructor
    assignments and the common boto3/factory pattern. But it covers the
    common cases for sink matching.
    """
    var_types: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Call):
                type_name = _get_call_name(node.value)
                if type_name:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            var_types[target.id] = type_name

                # Also handle the factory-call pattern:
                # client = boto3.client("secretsmanager")
                # Here the "type" is the string argument, not the method name.
                # This is how boto3, google-cloud, etc. create service clients.
                if (isinstance(node.value.func, ast.Attribute)
                        and node.value.func.attr in ("client", "Client")):
                    # The first argument is the service name
                    if node.value.args:
                        arg = node.value.args[0]
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    var_types[target.id] = arg.value
    return var_types


def _get_call_name(node: ast.Call) -> str:
    """Get the name of a call target (e.g., Path from Path(...))."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return _get_attr_chain(node.func)
    return ""


# ---------------------------------------------------------------------------
# Receiver-origin resolution (Work Order 1, Part 1 + Part 2 foundation).
#
# The goal is to answer "what produced this call receiver?" without relying
# primarily on variable names. The resolver supports:
#   - direct module attribute:        requests.put(...)
#   - constructor call:               WebClient("token").chat_postMessage(...)
#   - chained method call:            psycopg2.connect("dsn").cursor().execute(...)
#   - local variable assignment:      cursor = conn.cursor(); cursor.execute(...)
#   - module-level assignment:        github = Github("token"); github.get_repo(...)
#   - instance attribute assignment:  self.github = Github("token"); self.github.get_repo(...)
#   - alias imports:                  import psycopg2 as pg; pg.connect(...)
#
# The resolver is depth-limited (max ~3 origin hops), caches per file,
# terminates safely on cycles, and distinguishes strong evidence from
# heuristic evidence. Full interprocedural / cross-file dataflow is out of
# scope.
# ---------------------------------------------------------------------------


# Maximum number of origin hops when walking assignment chains.
_RECEIVER_ORIGIN_MAX_DEPTH = 3


@dataclass
class ReceiverOrigin:
    """Resolved origin of a call receiver.

    `chain` is the list of constructor / module / method hops from the
    outermost expression down to the receiver, e.g.:
        ["Github(...)", "get_repo(repo)"]   for github.get_repo(repo)
        ["psycopg2.connect(...)", "cursor()"] for psycopg2.connect(...).cursor()

    `confidence` is one of:
        strong    — origin established from a constructor call, module
                    attribute, or assignment traced to a constructor.
        heuristic — origin inferred from a naming convention only (e.g.
                    variable literally named `cursor`). Heuristic evidence
                    MUST NOT be presented as strongly bound (RULE 4).
    """

    expression: str
    origin: str
    chain: list[str]
    confidence: str  # "strong" | "heuristic" | "unknown"

    @property
    def is_strong(self) -> bool:
        return self.confidence == "strong"


def _origin_label_for_call(call: ast.Call) -> str:
    """Short human-readable label for a constructor/factory call.

    Returns strings like ``Github(...)`` or ``psycopg2.connect(...)`` so the
    chain is readable in briefs and findings.
    """
    name = _get_call_name(call)
    return f"{name}(...)" if name else "(...)"


def _resolve_receiver_origin(
    receiver: ast.expr,
    var_types: dict[str, str] | None,
    self_attr_origins: dict[str, str] | None,
    import_aliases: dict[str, str] | None,
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
    _cache: dict[int, ReceiverOrigin | None] | None = None,
) -> ReceiverOrigin | None:
    """Resolve what produced a call receiver.

    Returns ``None`` when no evidence can be gathered. Returns a
    ``ReceiverOrigin`` with ``confidence="heuristic"`` when only naming
    evidence is available — callers MUST treat heuristic evidence as weak
    (RULE 4).

    Per-file caching: pass a ``_cache`` dict (keyed by ``id(receiver)``)
    to avoid re-walking the same chain. The cache is per-file because
    var_types / self_attr_origins / import_aliases are per-file. The cache
    is only consulted at depth 0 to avoid merging caches across recursion.
    """
    if _depth == 0 and _cache is not None and id(receiver) in _cache:
        return _cache[id(receiver)]
    result = _resolve_receiver_origin_uncached(
        receiver, var_types, self_attr_origins, import_aliases,
        _depth=_depth, _seen=_seen, _cache=_cache,
    )
    if _depth == 0 and _cache is not None:
        _cache[id(receiver)] = result
    return result


def _resolve_receiver_origin_uncached(
    receiver: ast.expr,
    var_types: dict[str, str] | None,
    self_attr_origins: dict[str, str] | None,
    import_aliases: dict[str, str] | None,
    *,
    _depth: int = 0,
    _seen: set[int] | None = None,
    _cache: dict[int, ReceiverOrigin | None] | None = None,
) -> ReceiverOrigin | None:
    """Inner uncached resolver. Use _resolve_receiver_origin from callers."""
    if _depth > _RECEIVER_ORIGIN_MAX_DEPTH:
        return None
    if _seen is None:
        _seen = set()
    if id(receiver) in _seen:
        return None  # cycle safety
    _seen.add(id(receiver))

    # Form 2.1 / 2.2: receiver is itself a constructor call.
    #   WebClient("token").chat_postMessage(...)
    #   psycopg2.connect("dsn").cursor()           <- receiver of .execute()
    if isinstance(receiver, ast.Call):
        # Determine whether this is a SIMPLE constructor (WebClient("token"))
        # or a CHAINED method call on a constructor (psycopg2.connect("x").cursor()).
        # In the chained case, the Call's func is an Attribute whose .value is
        # itself a Call — we recurse to get the constructor origin, then append
        # the method hop to the chain. This is what makes
        #   psycopg2.connect("x").cursor().execute(query)
        # resolve to origin `psycopg2.connect` (strong) rather than `cursor`
        # (which would be a meaningless heuristic).
        call_func = receiver.func
        if isinstance(call_func, ast.Attribute) and isinstance(call_func.value, ast.Call):
            # Chained: <inner_call>.<method>(...)
            inner = _resolve_receiver_origin(
                call_func.value, var_types, self_attr_origins, import_aliases,
                _depth=_depth + 1, _seen=_seen, _cache=_cache,
            )
            if inner is not None:
                method_hop = f"{call_func.attr}()"
                return ReceiverOrigin(
                    expression=_short_expr(receiver),
                    origin=inner.origin,
                    chain=inner.chain + [method_hop],
                    confidence="strong" if inner.is_strong else "heuristic",
                )
            # Fall through to the simple-constructor branch if inner resolution
            # failed (rare; preserves existing behaviour for unknown shapes).
        # Simple constructor: WebClient("token"), Github("token"), etc.
        label = _origin_label_for_call(receiver)
        origin = _get_call_name(receiver) or label
        # _get_call_name returns only the last attr for Attribute funcs
        # (e.g., "cursor" for psycopg2.connect("x").cursor()). For the
        # simple-constructor case the func is typically a Name or a short
        # dotted attribute (github.Github), so this is correct. For chained
        # calls the branch above already handled it.
        origin = _resolve_qualified_name_through_aliases(origin, import_aliases)
        return ReceiverOrigin(
            expression=_short_expr(receiver),
            origin=origin,
            chain=[label],
            confidence="strong",
        )

    # Form 2.3 (attribute-on-call variant): receiver is an Attribute whose
    # value is a Call, e.g. `psycopg2.connect("dsn").cursor` (without the
    # trailing ()). This is rare as a direct receiver but handled for
    # completeness.
    if isinstance(receiver, ast.Attribute) and isinstance(receiver.value, ast.Call):
        inner = _resolve_receiver_origin(
            receiver.value, var_types, self_attr_origins, import_aliases,
            _depth=_depth + 1, _seen=_seen, _cache=_cache,
        )
        if inner is not None:
            return ReceiverOrigin(
                expression=_short_expr(receiver),
                origin=inner.origin,
                chain=inner.chain + [f"{receiver.attr}()"],
                confidence="strong" if inner.is_strong else "heuristic",
            )

    # Form 2.3b: receiver is an Attribute on a bare Name (not self).
    #   client.messages.create(...)   where client = mailgun.Client(...)
    #   sg.mail.send(...)             where sg = SendGridAPIClient(...)
    # The receiver of .create() is `client.messages` (Attribute on Name).
    # We resolve the Name through var_types, then append the attr hop.
    if isinstance(receiver, ast.Attribute) and isinstance(receiver.value, ast.Name) and receiver.value.id != "self":
        inner = _resolve_receiver_origin(
            receiver.value, var_types, self_attr_origins, import_aliases,
            _depth=_depth + 1, _seen=_seen, _cache=_cache,
        )
        if inner is not None and inner.is_strong:
            return ReceiverOrigin(
                expression=_short_expr(receiver),
                origin=inner.origin,
                chain=inner.chain + [f"{receiver.attr}"],
                confidence="strong",
            )

    # Form 2.4 / 2.5: receiver is a bare Name (local or module-level var).
    #   github.get_repo(repo)             where github = Github("token")
    #   cursor.execute(query)             where cursor = conn.cursor()
    #   requests.put(url)                 where requests is a module import
    if isinstance(receiver, ast.Name):
        var_name = receiver.id
        # Strong evidence: var_types maps the variable to a constructor.
        if var_types and var_name in var_types:
            mapped = var_types[var_name]
            mapped = _resolve_qualified_name_through_aliases(mapped, import_aliases)
            # A constructor assignment (github = Github("token")) stores the
            # call name "Github" — strong evidence. A factory assignment
            # (client = boto3.client("s3")) stores the service name "s3" —
            # also strong evidence for the boto3 family.
            return ReceiverOrigin(
                expression=var_name,
                origin=mapped,
                chain=[f"{mapped}(...)"] if mapped else [],
                confidence="strong",
            )
        # Form 2.1 fallback: the name might be a module import
        # (requests.put(...), smtplib.SMTP(...)). We cannot prove this
        # without tracking imports, so we return a HEURISTIC origin with
        # the name itself. Callers that require strong evidence (like the
        # A2A exclusion) will ignore this; callers that want to surface
        # the receiver for reporting can use it.
        return ReceiverOrigin(
            expression=var_name,
            origin=var_name,
            chain=[var_name],
            confidence="heuristic",
        )

    # Form 2.6: receiver is `self.<attr>`.
    #   self.github.get_repo(...)
    # Strong only when self_attr_origins maps the attr to a constructor.
    if isinstance(receiver, ast.Attribute) and isinstance(receiver.value, ast.Name) and receiver.value.id == "self":
        attr = receiver.attr
        if self_attr_origins and attr in self_attr_origins:
            mapped = self_attr_origins[attr]
            mapped = _resolve_qualified_name_through_aliases(mapped, import_aliases)
            return ReceiverOrigin(
                expression=f"self.{attr}",
                origin=mapped,
                chain=[f"self.{attr}", f"{mapped}(...)"] if mapped else [f"self.{attr}"],
                confidence="strong",
            )
        # Heuristic-only: attr name matches a known pattern. Flag heuristic.
        return None

    return None


def _short_expr(node: ast.AST) -> str:
    """Best-effort short text representation of an AST node for chains."""
    try:
        return ast.unparse(node)[:80]
    except Exception:
        return "<expr>"


def _resolve_qualified_name_through_aliases(
    name: str, import_aliases: dict[str, str] | None
) -> str:
    """Rewrite the leading segment of a dotted name through import aliases.

    For example, if ``import psycopg2 as pg`` is in scope, ``pg.connect``
    resolves to ``psycopg2.connect``. Aliases are only applied to the first
    segment — we do not chase cross-module renames.
    """
    if not import_aliases or not name:
        return name
    if "." not in name:
        # Bare name that might be an aliased import.
        return import_aliases.get(name, name)
    head, _, tail = name.partition(".")
    if head in import_aliases:
        return f"{import_aliases[head]}.{tail}"
    return name


def _build_self_attr_origins(tree: ast.Module) -> dict[str, str]:
    """Build a map of `self.<attr>` names to their constructor call names.

    Covers the common pattern:
        class Foo:
            def __init__(self):
                self.github = Github("token")
                self.client = A2AClient(...)
    which produces ``{"github": "Github", "client": "A2AClient"}``.

    This is file-local and best-effort — it does not chase inheritance or
    cross-file assignments.
    """
    origins: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if (isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, (ast.Name, ast.Attribute))):
                ctor = _get_call_name(node.value)
                for target in node.targets:
                    if (isinstance(target, ast.Attribute)
                            and isinstance(target.value, ast.Name)
                            and target.value.id == "self"):
                        if ctor:
                            origins[target.attr] = ctor
    return origins


def _build_import_aliases(tree: ast.Module) -> dict[str, str]:
    """Build a map of alias -> original module name from import statements.

    Covers:
        import psycopg2 as pg             -> {"pg": "psycopg2"}
        from github import Github as GH   -> {"GH": "Github"}  (name-level)
        import github                     -> (no alias, not added)
    """
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
    return aliases


def _receiver_origin_is_excluded(
    receiver: ast.expr,
    excluded_receivers: list[str],
    var_types: dict[str, str] | None,
    self_attr_origins: dict[str, str] | None = None,
    import_aliases: dict[str, str] | None = None,
    cache: dict[int, ReceiverOrigin | None] | None = None,
) -> bool:
    """Return True only when there is ORIGIN evidence that the receiver is
    a member of ``excluded_receivers``.

    Origin evidence (strong):
      - var_types maps the receiver variable to a constructor whose name
        matches an excluded receiver (covers `client = A2AClient(...)`).
      - the receiver is a direct constructor call to an excluded receiver
        (covers `A2AClient(...).send_message(...)`).
      - the receiver is `self.<attr>` and self_attr_origins maps the attr
        to an excluded constructor.

    Name-only evidence (heuristic) is NOT sufficient to exclude — that
    would create false negatives (RULE 7). If a future Part 2 caller wants
    to treat heuristic evidence as weak rather than clean, it can call
    `_resolve_receiver_origin` directly and inspect `.confidence`.
    """
    origin = _resolve_receiver_origin(
        receiver, var_types, self_attr_origins, import_aliases, _cache=cache,
    )
    if origin is None or not origin.origin:
        return False
    # Only exclude on STRONG evidence. Heuristic-only matches must not
    # suppress a finding (RULE 4 + RULE 7).
    if not origin.is_strong:
        return False
    low = origin.origin.lower()
    # Match on the final segment (e.g. "A2AClient" from "agno.client.a2a.A2AClient")
    # as well as the full dotted form, so excluded_receivers can list either.
    final = low.rsplit(".", 1)[-1]
    for excluded in excluded_receivers:
        ex = excluded.lower()
        if ex == low or ex == final or low.endswith("." + ex):
            return True
    return False


def _match_call(
    node: ast.Call,
    rule: SinkRule,
    var_types: dict[str, str] | None = None,
    *,
    self_attr_origins: dict[str, str] | None = None,
    import_aliases: dict[str, str] | None = None,
    origin_cache: dict[int, ReceiverOrigin | None] | None = None,
) -> bool:
    match_type = rule.match.get("type", "")
    if match_type == "name_call":
        return _match_name_call(node, rule)
    elif match_type == "attr_call":
        return _match_attr_call(node, rule, var_types)
    elif match_type == "qualified_call":
        return _match_qualified_call(
            node, rule, var_types,
            self_attr_origins=self_attr_origins,
            import_aliases=import_aliases,
            origin_cache=origin_cache,
        )
    elif match_type == "subprocess_deploy":
        return _match_subprocess_deploy(node)
    elif match_type == "github_rest_mutation":
        return _match_github_rest_mutation(node)
    # open_write and sql_execute_pattern are handled in the main detect_sinks loop
    return False


def _match_qualified_call(
    node: ast.Call,
    rule: SinkRule,
    var_types: dict[str, str] | None = None,
    *,
    self_attr_origins: dict[str, str] | None = None,
    import_aliases: dict[str, str] | None = None,
    origin_cache: dict[int, ReceiverOrigin | None] | None = None,
) -> bool:
    """Match calls by their full qualified dotted name (e.g., subprocess.run).

    This is the SAFE replacement for the cross-product matching in attr_call.
    Instead of matching module_patterns × func_patterns (which produces false
    positives like asyncio.run matching EXEC-SHELL because asyncio is a module
    and run is a func), qualified_call matches the FULL dotted name of the call
    against an explicit list of known-dangerous qualified names.

    Supports:
      - Direct qualified calls: subprocess.run(...), os.system(...)
      - Variable-type tracking: p = Path(...); p.unlink() matches Path.unlink
      - Chained calls: boto3.client("s3").delete_object() matches boto3.client
    """
    qualified_patterns = rule.match.get("qualified_patterns", [])
    if not qualified_patterns:
        return False

    # RECEIVER EXCLUSION: some verbs are shared between a consequential
    # external channel and internal framework plumbing. `send_message` is
    # both "send a Slack message" and "hand a task to another agent over
    # A2A". The second is inter-agent transport, not a side effect on the
    # outside world, and it is the dominant false-positive category recorded
    # in the r05 negative result. Mirrors the _is_db_receiver constraint.
    #
    # DISCIPLINE (Work Order 1, Part 1): the exclusion must require evidence
    # that the receiver is an A2A / agent-transport object — not a bare
    # method name. A bare name fallback (`or recv.id`) is forbidden because
    # it would falsely suppress a real SMTP send if the variable happened to
    # be named `a2a_client`. Origin evidence is established by:
    #   - var_types mapping the receiver variable to a known A2A constructor
    #     (covers `client = A2AClient(...); client.send_message(...)`);
    #   - the receiver being a direct constructor call to a known A2A client
    #     (covers `A2AClient(...).send_message(...)`);
    #   - the receiver being `self.<attr>` where the attr name matches a
    #     known A2A client name AND the class assigned that attr from a
    #     known A2A constructor in __init__ (best-effort, file-local).
    # Name-only matches on the receiver variable are NOT sufficient.
    excluded_receivers = rule.match.get("exclude_receiver_types", [])
    if excluded_receivers and isinstance(node.func, ast.Attribute):
        if _receiver_origin_is_excluded(
            node.func.value, excluded_receivers, var_types,
            self_attr_origins=self_attr_origins,
            import_aliases=import_aliases,
            cache=origin_cache,
        ):
            return False

    # Get the full dotted name of the call
    if isinstance(node.func, ast.Name):
        call_name = node.func.id
    elif isinstance(node.func, ast.Attribute):
        call_name = _get_attr_chain(node.func)
    else:
        return False

    # Direct match against qualified patterns
    pattern_matched = False
    for pattern in qualified_patterns:
        if call_name == pattern:
            pattern_matched = True
            break
        # Also match if the call name ends with the pattern (e.g., pattern is
        # "system" and call is "os.system")
        if call_name.endswith("." + pattern):
            pattern_matched = True
            break

    # Variable-type tracking: if p = Path(...), then p.unlink() matches "Path.unlink"
    if not pattern_matched and var_types and isinstance(node.func, ast.Attribute):
        root = node.func
        while isinstance(root.value, ast.Attribute):
            root = root.value
        if isinstance(root.value, ast.Name):
            var_name = root.value.id
            inferred_type = var_types.get(var_name)
            if inferred_type:
                # Replace the variable name with its inferred type
                typed_name = call_name.replace(var_name, inferred_type, 1)
                for pattern in qualified_patterns:
                    if typed_name == pattern:
                        pattern_matched = True
                        break
                    if typed_name.endswith("." + pattern):
                        pattern_matched = True
                        break
                # Also check just the type.method part
                if not pattern_matched and "." in call_name:
                    method = call_name.split(".")[-1]
                    type_method = f"{inferred_type.split('.')[-1]}.{method}"
                    for pattern in qualified_patterns:
                        if type_method == pattern:
                            pattern_matched = True
                            break

    # Chained-call resolution: boto3.client("s3").delete_object()
    if not pattern_matched and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
        inner_call = node.func.value
        if isinstance(inner_call.func, ast.Attribute):
            inner_name = _get_attr_chain(inner_call.func)
            method = node.func.attr
            full = f"{inner_name}.{method}"
            for pattern in qualified_patterns:
                if full == pattern or full.endswith("." + pattern):
                    pattern_matched = True
                    break

    if not pattern_matched:
        return False

    # ORIGIN GATE (Work Order 1, Part 3): for rules that bind generic
    # method names (create_file, delete, edit, ...) to a specific provider
    # surface, require receiver-origin evidence. This prevents false
    # positives where any object happens to have a method with the same
    # name (e.g., a non-GitHub repo.edit()).
    required_constructors = rule.match.get("required_origin_constructors", [])
    required_segments = rule.match.get("required_origin_chain_segments", [])
    if required_constructors or required_segments:
        if not isinstance(node.func, ast.Attribute):
            return False
        origin = _resolve_receiver_origin(
            node.func.value, var_types, self_attr_origins, import_aliases,
            _cache=origin_cache,
        )
        if origin is None:
            return False
        # Check constructor evidence (strong only).
        if required_constructors and origin.is_strong:
            low = origin.origin.lower()
            final = low.rsplit(".", 1)[-1]
            for ctor in required_constructors:
                cl = ctor.lower()
                cf = cl.rsplit(".", 1)[-1]
                if cl == low or cf == final or low.endswith("." + cf):
                    return True
        # Check chain-segment evidence. The chain is the list of hops
        # (e.g., ["Github(...)", "get_repo(repo)"]). We match segment
        # names against the required list. This catches the common
        # PyGithub idiom: github.get_repo(repo).create_file(...) where
        # the chain includes "get_repo(repo)".
        if required_segments and origin.chain:
            chain_text = " ".join(origin.chain).lower()
            for seg in required_segments:
                seg_l = seg.lower()
                # Match "get_repo(" as a segment prefix.
                if seg_l + "(" in chain_text or seg_l in chain_text:
                    return True
        # Pattern matched but origin gate failed — do not fire.
        return False

    return True


def _match_name_call(node: ast.Call, rule: SinkRule) -> bool:
    """Match bare function calls like refund(), delete(), sendmail()."""
    if not isinstance(node.func, ast.Name):
        return False
    func_name = node.func.id
    patterns = rule.match.get("func_patterns", [])
    return func_name in patterns


def _match_attr_call(node: ast.Call, rule: SinkRule, var_types: dict[str, str] | None = None) -> bool:
    """Match attribute calls like stripe.Refund.create().

    The module_patterns are matched against SEGMENTS of the attribute chain,
    not as substrings. This prevents false positives like "db" matching
    "sandbox.delete" (where "db" appears inside "sandbox" as a substring).

    Variable-type tracking: if var_types maps the root variable to a type
    name (e.g., p → Path), that type name is also checked against module_patterns.

    Chained-call resolution: if the attribute chain starts with a Call node
    (e.g., boto3.client("s3").delete_object()), the inner call's dotted name
    (boto3.client) is added to the segments to check. This catches the common
    idiom of factory-call-then-method.
    """
    if not isinstance(node.func, ast.Attribute):
        return False
    func_name = node.func.attr
    func_patterns = rule.match.get("func_patterns", [])
    if func_name not in func_patterns:
        return False

    # Check the module/object part
    module_patterns = rule.match.get("module_patterns", [])
    if not module_patterns:
        return True  # any module matches

    # Walk the attribute chain to get the full name
    full_name = _get_attr_chain(node.func)
    chain_segments = full_name.split(".")

    # Match if any segment of the chain exactly equals a module pattern.
    for mod_pattern in module_patterns:
        for segment in chain_segments:
            if segment == mod_pattern:
                return True

    # Check variable-type map: if p = Path(...), then p.unlink() should
    # match the "Path" module pattern.
    if var_types and isinstance(node.func.value, ast.Name):
        var_name = node.func.value.id
        inferred_type = var_types.get(var_name)
        if inferred_type:
            # Check the type name and its last segment (e.g., "pathlib.Path" → "Path")
            type_segments = inferred_type.split(".")
            for mod_pattern in module_patterns:
                if inferred_type == mod_pattern:
                    return True
                if type_segments[-1] == mod_pattern:
                    return True

    # Chained-call resolution: if the attribute chain starts with a Call
    # (e.g., boto3.client("s3").delete_object()), resolve the inner call's
    # dotted name and check its segments against module_patterns.
    # This catches the very common factory-then-method idiom that would
    # otherwise be a silent miss.
    if isinstance(node.func.value, ast.Call):
        inner_call = node.func.value
        inner_name = _get_call_name(inner_call)
        if inner_name:
            inner_segments = inner_name.split(".")
            for mod_pattern in module_patterns:
                for segment in inner_segments:
                    if segment == mod_pattern:
                        return True

    return False


def _is_open_write_call(node: ast.Call) -> bool:
    """Check if this is an open() call in write/append mode.

    Matches:
        open(path, "w")
        open(path, "wb")
        open(path, "a")
        open(path, "ab")
        open(path, "w+")
        open(path, mode="w")
        open(path, mode="wb")

    Does NOT match:
        open(path)           # read-only (default)
        open(path, "r")
        open(path, "rb")
    """
    if not isinstance(node.func, ast.Name):
        return False
    if node.func.id != "open":
        return False

    # Check positional args (2nd arg is mode)
    if len(node.args) >= 2:
        mode = _extract_string_from_node(node.args[1])
        if mode and _is_write_mode(mode):
            return True

    # Check keyword args (mode=...)
    for kw in node.keywords:
        if kw.arg == "mode":
            mode = _extract_string_from_node(kw.value)
            if mode and _is_write_mode(mode):
                return True

    return False


def _is_write_mode(mode: str) -> bool:
    """Check if a file mode string indicates write/append."""
    return any(m in mode for m in ("w", "a", "x", "+"))


def _is_sql_execute_call(
    node: ast.Call,
    rule: SinkRule,
    *,
    var_types: dict[str, str] | None = None,
    self_attr_origins: dict[str, str] | None = None,
    import_aliases: dict[str, str] | None = None,
    origin_cache: dict[int, ReceiverOrigin | None] | None = None,
    parent_map: dict[int, ast.AST] | None = None,
    env: "_FlowEnv | None" = None,
) -> bool:
    """Check if this is a cursor.execute() or cursor.executemany() call.

    The SINK is the execute/executemany/executescript method call itself.
    The SQL argument's content is a SEVERITY MODIFIER, not a gate:

      literal SQL containing DROP/DELETE/TRUNCATE/ALTER  -> HIGH (destructive)
      non-literal SQL (variable, f-string, concatenation) -> HIGH (caller-controlled)
      literal SELECT-only                                 -> not reported

    RECEIVER CONSTRAINT (Work Order 1, Part 2.9): the call must be on a
    database receiver. A bare ``.execute()`` on any object (e.g.,
    ``step.execute()``, ``task.execute()``) does NOT match. Evidence that
    the receiver is a DB connection or cursor is established via
    receiver-origin resolution:

      - STRONG: the receiver origin traces to a known DB constructor or
        DB-driver-prefixed name (``psycopg2.connect``, ``sqlite3.connect``,
        ``create_engine``, ``Connection``, ``Cursor``, etc.). This covers
        chained forms like ``psycopg2.connect(dsn).cursor().execute(q)``
        that the previous name-based logic missed.
      - HEURISTIC (fallback): the receiver variable name matches a known
        DB receiver name (``conn``, ``cursor``, ``cur``, ``session``,
        ``engine``, ``db``). This preserves existing recall on the common
        ``cursor.execute(query)`` idiom where ``cursor`` is just a
        variable name with no constructor trace. Heuristic matches are
        acceptable here because the sink (.execute with a non-literal
        arg) is itself strong evidence — the receiver name adds
        confirming evidence rather than carrying the whole decision.

    This prevents false positives like agno's ``step.execute()`` matching
    DATA-DELETE-SQL at HIGH severity.
    """
    if not isinstance(node.func, ast.Attribute):
        return False
    method_name = node.func.attr
    if method_name not in ("execute", "executemany", "executescript", "exec"):
        return False

    # Must have at least one argument (the SQL)
    if not node.args:
        return False

    # RECEIVER CONSTRAINT: check that the receiver looks like a DB connection
    receiver = node.func.value
    if not _is_db_receiver(
        receiver,
        var_types=var_types,
        self_attr_origins=self_attr_origins,
        import_aliases=import_aliases,
        origin_cache=origin_cache,
    ):
        return False

    patterns = rule.match.get("patterns", [])
    first_arg = node.args[0]

    # Check if the first arg is a string literal
    text = _extract_string_from_node(first_arg)
    if text:
        # Literal SQL — check if it contains dangerous patterns
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True
        # Literal SELECT-only — not reported
        return False

    # SQL whose text is not one literal is classified by its verb, so a
    # SELECT is never reported as a deletion. `f"SELECT ... {x}"`, a local
    # holding it, `sql.SQL("SELECT ...").format(...)` and `text("...")` all
    # have a known verb.
    verbs = set(rule.match.get("verbs", []))
    values = [first_arg]
    if isinstance(first_arg, ast.Name) and parent_map is not None:
        values = _local_string_assignments(first_arg, node, parent_map) or [first_arg]
    texts = [_sql_text(v) for v in values]
    known = [_sql_verb(t) for t in texts if t is not None]
    if len(known) == len(texts) and None not in known:
        if any(re.search(p, t, re.IGNORECASE) for t in texts for p in patterns):
            return True
        func = _find_enclosing_function_with_parents(node, parent_map) if parent_map is not None else None
        derived = _param_derived_names(func, env) if func is not None else set()
        # Fixed text with bind parameters: nothing for the caller to change.
        if not any(_derives(v, derived, env) for v in values):
            return False
        # Text containing DELETE/DROP anywhere belongs to the deletion rule.
        if any(_SQL_DESTRUCTIVE.search(t) for t in texts):
            return "DELETE" in verbs
        return bool(set(known) & verbs)

    # The verb is unknown (a parameter, an attribute, a call result): the
    # caller controls the whole statement, so it can delete. Reported once,
    # by the deletion rule.
    return "DELETE" in verbs or not verbs


_SQL_DESTRUCTIVE = re.compile(r"\b(DELETE\s+FROM|DROP\s+(TABLE|DATABASE))\b", re.IGNORECASE)
_SQL_VERB = re.compile(
    r"^(?:\s|\(|--[^\n]*\n|/\*.*?\*/)*"
    r"(SELECT|WITH|SHOW|DESCRIBE|DESC|EXPLAIN|VALUES|INSERT|UPDATE|MERGE|REPLACE|UPSERT|TRUNCATE|ALTER|CREATE|DELETE|DROP)\b",
    re.IGNORECASE | re.DOTALL,
)
_SQL_WRITE_WORD = re.compile(r"\b(INSERT\s+INTO|UPDATE|MERGE|DELETE)\b", re.IGNORECASE)


def _sql_verb(text: str) -> str | None:
    """The statement's verb, or None when the text does not start with one."""
    m = _SQL_VERB.match(text)
    if m is None:
        return None
    verb = m.group(1).upper()
    if verb in ("WITH", "EXPLAIN"):  # a CTE or EXPLAIN ANALYZE can wrap a write
        w = _SQL_WRITE_WORD.search(text)
        return w.group(1).split()[0].upper() if w else "SELECT"
    return verb


def _sql_text(node: ast.expr) -> str | None:
    """Literal text of a SQL expression, seen through SQL(...), text(...), dedent(...) and .format()."""
    if isinstance(node, ast.Call):
        name = _get_call_name(node).rsplit(".", 1)[-1] or (
            node.func.attr if isinstance(node.func, ast.Attribute) else "")
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("format", "strip"):
            return _sql_text(node.func.value)
        if name in ("SQL", "text", "dedent") and len(node.args) == 1:
            return _sql_text(node.args[0])
        return None
    return _extract_string_from_node(node)


def _local_string_assignments(
    name: ast.Name, call: ast.Call, parent_map: dict[int, ast.AST]
) -> list[ast.expr] | None:
    """The string expressions assigned to ``name`` in the function enclosing ``call``.

    Returns None (unresolved) unless the name is a local of that function and
    every assignment to it is a single-target ``name = <string expression>``.
    Any other binding (a parameter, augmented assignment, tuple unpacking,
    loop target, ``with ... as``, walrus) leaves it unresolved.
    """
    func = _find_enclosing_function_with_parents(call, parent_map)
    if func is None:
        return None
    a = func.args
    params = {x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)}
    if a.vararg:
        params.add(a.vararg.arg)
    if a.kwarg:
        params.add(a.kwarg.arg)
    if name.id in params:
        return None
    values: list[ast.expr] = []
    for n in _function_body_nodes(func):
        if isinstance(n, ast.Assign):
            if any(name.id in _target_names(t) for t in n.targets):
                if len(n.targets) != 1 or not isinstance(n.targets[0], ast.Name):
                    return None
                if isinstance(n.value, ast.Constant) and n.value.value is None:
                    continue  # `query = None` placeholder: nothing to execute
                if _sql_text(n.value) is None:
                    return None
                values.append(n.value)
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            if name.id in _target_names(n.target):
                return None
        elif isinstance(n, (ast.For, ast.AsyncFor)):
            if name.id in _target_names(n.target):
                return None
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars is not None and name.id in _target_names(item.optional_vars):
                    return None
    return values or None


# Names that indicate a database receiver (heuristic fallback only).
_DB_RECEIVER_NAMES = frozenset({
    "conn", "connection", "cur", "cursor", "session", "engine",
    "db", "database", "client", "cnx",
})

# DB driver module names that, if the receiver origin traces through one,
# indicate DB context (strong evidence).
_DB_DRIVER_IMPORTS = frozenset({
    "sqlite3", "psycopg2", "psycopg", "asyncpg", "sqlalchemy",
    "pymysql", "mysql", "cx_Oracle", "pyodbc", "mongodb",
    "pymongo", "redis", "cassandra",
})

# Constructor / factory names that, if the receiver origin traces to one,
# indicate DB context (strong evidence). Matched on the final segment of
# the resolved origin so dotted forms like ``psycopg2.connect`` match.
_DB_CONNECT_NAMES = frozenset({
    "connect", "create_engine", "create_async_engine",
    "Connection", "Cursor",
})


def _origin_is_db(origin: ReceiverOrigin) -> bool:
    """Return True when a resolved origin is strong DB evidence."""
    if not origin or not origin.is_strong:
        return False
    low = origin.origin.lower()
    final = low.rsplit(".", 1)[-1]
    # Driver-module prefix: psycopg2.connect, sqlite3.connect, sqlalchemy.create_engine
    for driver in _DB_DRIVER_IMPORTS:
        if low.startswith(driver + ".") or low == driver:
            return True
    # Constructor / factory name: connect, create_engine, Connection, Cursor
    for connect_name in _DB_CONNECT_NAMES:
        cn = connect_name.lower()
        if final == cn or low.endswith("." + cn):
            return True
    return False


def _identifier_tokens(name: str) -> set[str]:
    """Split an identifier into lowercase word tokens.

    Handles snake_case, camelCase, PascalCase, SCREAMING_CASE and digits:
      ``self.db_session`` -> {"self", "db", "session"}
      ``sandbox_backend``  -> {"sandbox", "backend"}
      ``asyncSession``     -> {"async", "session"}
    """
    tokens: set[str] = set()
    for part in re.split(r"[^A-Za-z0-9]+", name):
        if not part:
            continue
        for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z]*|[a-z]+|[0-9]+", part):
            tokens.add(word.lower())
    return tokens


def _name_looks_db(name: str) -> bool:
    """Heuristic: does a variable/attribute name look DB-ish?

    Used only as a fallback when origin resolution returns heuristic
    evidence (RULE 4). The sink itself (.execute with a non-literal arg)
    is strong evidence, so a DB-ish name is sufficient confirming
    evidence here. Callers that need strict binding MUST use
    _origin_is_db instead.

    Matching is anchored to WORD TOKENS, not raw substrings. An unanchored
    substring test accepts any identifier that merely contains a DB name:
    ``sandbox`` contains "db" (san-DB-ox), so ``sandbox.execute(cmd)`` was
    reported as DATA-DELETE-SQL at HIGH severity -- a shell executor
    mislabelled as destructive SQL. That is the same defect class as agno's
    ``step.execute()``, which the receiver constraint was added to fix;
    the constraint narrowed it rather than closing it.

    Receivers whose NAME is uninformative but whose ORIGIN traces to a DB
    constructor (``curr = conn.cursor()``) are still accepted -- by
    _origin_is_db, which runs first in _is_db_receiver.
    """
    return bool(_identifier_tokens(name) & _DB_RECEIVER_NAMES)


def _is_db_receiver(
    receiver: ast.expr,
    *,
    var_types: dict[str, str] | None = None,
    self_attr_origins: dict[str, str] | None = None,
    import_aliases: dict[str, str] | None = None,
    origin_cache: dict[int, ReceiverOrigin | None] | None = None,
) -> bool:
    """Check if a call receiver looks like a database connection or cursor.

    Conservative: returns True only when there's positive evidence the
    receiver is a DB object. This prevents false positives on generic
    .execute() calls (step.execute(), task.execute(), etc.).

    Resolution order (Work Order 1, Part 2.9):
      1. Resolve the receiver origin. If STRONG and DB-tracing, return True.
      2. If the origin is heuristic (name-only), apply the legacy
         name-based heuristic as a fallback. This preserves recall on
         ``cursor.execute(query)`` where ``cursor`` is just a variable
         name. The fallback is acceptable because the sink itself
         (.execute with a non-literal arg) is strong evidence.
      3. Otherwise return False.
    """
    # Resolve the origin first.
    origin = _resolve_receiver_origin(
        receiver, var_types, self_attr_origins, import_aliases,
        _cache=origin_cache,
    )

    # Strong DB origin — accept.
    if origin is not None and _origin_is_db(origin):
        return True

    # Heuristic fallback: name-based check on the receiver expression.
    # This preserves the existing recall on cursor.execute(query) where
    # cursor is a bare variable name with no constructor trace.
    if isinstance(receiver, ast.Name):
        return _name_looks_db(receiver.id)
    if isinstance(receiver, ast.Attribute):
        # self.conn.execute(...), self.cursor.execute(...)
        if isinstance(receiver.value, ast.Name) and receiver.value.id == "self":
            return _name_looks_db(receiver.attr)
        # connection.cursor().execute(...) — receiver is a Call handled above;
        # if origin resolution returned heuristic, fall back to the attr name.
        return _name_looks_db(receiver.attr)
    return False


def _extract_string_from_node(node: ast.expr) -> str | None:
    """Extract a string value from an AST node (constant, f-string, or joined string)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        # f-string — concatenate all string parts
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                parts.append("{var}")
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _extract_string_from_node(node.left)
        right = _extract_string_from_node(node.right)
        if left is not None:
            return left + (right or "")
    return None


def _match_subprocess_deploy(node: ast.Call) -> bool:
    """Match subprocess/os.system calls with deployment keywords in args."""
    if not isinstance(node.func, ast.Attribute):
        return False
    func_name = node.func.attr
    if func_name not in ("run", "call", "Popen", "check_call", "check_output", "system"):
        return False

    # Check the object part — must be subprocess or os
    if isinstance(node.func.value, ast.Name):
        if node.func.value.id not in ("subprocess", "os"):
            return False
    else:
        return False

    # Check args for deploy keywords
    deploy_keywords = ("terraform", "kubectl", "helm", "ansible", "deploy", "rollback")
    for arg in node.args:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            for kw in deploy_keywords:
                if kw in arg.value.lower():
                    return True
    # Also check list args (common for subprocess.run(["kubectl", "apply"]))
    for arg in node.args:
        if isinstance(arg, ast.List):
            for elt in arg.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    for kw in deploy_keywords:
                        if kw in elt.value.lower():
                            return True
    return False


# HTTP methods that, when targeted at the GitHub REST API, indicate a
# repository mutation. GET/HEAD are excluded — they are read-only.
_GITHUB_REST_MUTATION_METHODS = frozenset({"post", "put", "patch", "delete"})

# Path suffixes (lowercased) that mark a GitHub REST URL as a mutation
# surface. Matched as substrings of the URL so f-string templates like
# f"https://api.github.com/repos/{owner}/{repo}/contents/{path}" match.
_GITHUB_REST_MUTATION_PATHS = (
    "/contents",
    "/git/refs",
    "/git/tags",
    "/releases",
    "/pulls",
    "/merges",
    "/branches",
    "/git/commits",
    "/git/trees",
    "/git/blobs",
)


def _match_github_rest_mutation(node: ast.Call) -> bool:
    """Match requests/httpx/aiohttp calls to GitHub REST API mutation paths.

    Covers:
        requests.put("https://api.github.com/repos/{owner}/{repo}/contents/{path}", ...)
        requests.post("https://api.github.com/repos/{owner}/{repo}/git/refs", ...)
        httpx.delete(f"https://api.github.com/repos/{repo}/pulls/{n}", ...)

    The matcher requires BOTH:
      1. An HTTP mutation method (post/put/patch/delete) — not GET/HEAD.
      2. A URL (first arg) that contains "api.github.com" AND one of the
         mutation path suffixes (/contents, /git/refs, /releases, /pulls,
         /merges, /branches, /git/commits, /git/trees, /git/blobs).

    This prevents false positives on:
      - GET requests to api.github.com (read-only).
      - POST requests to other hosts (not GitHub).
      - POST requests to GitHub paths that are not mutation surfaces.
    """
    if not isinstance(node.func, ast.Attribute):
        return False
    method = node.func.attr.lower()
    if method not in _GITHUB_REST_MUTATION_METHODS:
        return False
    # Receiver must be requests/httpx/aiohttp/urllib or a session/client
    # derived from them. We accept any receiver here because the URL gate
    # is the primary precision control — a non-HTTP library won't have
    # an api.github.com URL in its first arg.
    if not node.args:
        return False
    url_text = _extract_string_from_node(node.args[0])
    if not url_text:
        return False
    url_low = url_text.lower()
    if "api.github.com" not in url_low and "github.com/api" not in url_low:
        return False
    return any(path in url_low for path in _GITHUB_REST_MUTATION_PATHS)


def _get_attr_chain(node: ast.Attribute) -> str:
    """Get the full dotted name of an attribute chain (e.g., stripe.Refund.create)."""
    parts = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _call_to_text(node: ast.Call) -> str:
    """The complete source text of the call (never truncated: authority compilation reads targets from
    structured evidence, and reporting layers shorten for display themselves)."""
    try:
        return ast.unparse(node)
    except Exception:
        return "<call>"
