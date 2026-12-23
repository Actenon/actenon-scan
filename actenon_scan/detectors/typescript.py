"""TypeScript/JavaScript analyser using tree-sitter.

Lazy-imports tree_sitter so the base install (without the [typescript]
extra) never imports it. A base install must work with the extra absent.

The analyser ports the Python rule catalogue to TypeScript call expressions,
matching on both member expressions (stripe.refunds.create) and bare
identifiers (execSync). Findings use the SAME rule IDs and categories as
Python so output is language-agnostic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class TSFinding:
    """A TypeScript/JavaScript sink finding.

    Mirrors the Python SinkFinding shape so the engine can treat them
    identically.
    """
    rule_id: str
    category: str
    severity: str
    description: str
    line: int
    col: int
    call_text: str
    # Work Order 1.5: guard-state fields (parity with Go's GoFinding).
    # Empty string means "no guard found"; "guarded" means suppress;
    # "weak" means downgrade to LOW; "unbound" means downgrade to MEDIUM.
    guard_status: str = ""
    guard_message: str = ""


# TypeScript sink rules — same rule IDs and categories as Python.
# Each rule maps to a list of qualified call patterns to match.
TS_SINK_RULES: list[dict[str, Any]] = [
    # ── payments ──────────────────────────────────────────────────
    {
        "id": "PAY-STRIPE-REFUND",
        "category": "payments",
        "severity": "high",
        "description": "Stripe refund/charge/payout call in agent tool",
        "patterns": [
            "stripe.refunds.create",
            "stripe.charges.create",
            "stripe.charges.refund",
            "stripe.payouts.create",
            "stripe.transfers.create",
            "stripe.paymentIntents.create",
            "stripe.paymentIntents.capture",
            "stripe.paymentIntents.cancel",
        ],
    },
    {
        "id": "PAY-GENERIC-REFUND",
        "category": "payments",
        "severity": "high",
        "description": "Generic payment refund/charge call",
        "patterns": [
            "refund",
            "createCharge",
            "createRefund",
            "issueRefund",
            "processRefund",
        ],
        # Work Order 1.8: these are bare payment verbs that collide with
        # common method names. `order.refund()`, `billing.createCharge()`,
        # etc. would false-positive without bare_only. The qualified forms
        # (stripe.refunds.create, etc.) are in PAY-STRIPE-REFUND.
        "bare_only_patterns": ["refund", "createCharge", "createRefund", "issueRefund", "processRefund"],
    },
    # ── shell_execution ───────────────────────────────────────────
    {
        "id": "EXEC-SHELL",
        "category": "shell_execution",
        "severity": "high",
        "description": "Shell/command execution via child_process",
        "patterns": [
            "execSync",
            "exec",
            "spawn",
            "spawnSync",
            "execFile",
            "execFileSync",
            "child_process.exec",
            "child_process.execSync",
            "child_process.spawn",
            "child_process.spawnSync",
            "child_process.execFile",
            "child_process.execFileSync",
            "Bun.spawn",
            "Bun.spawnSync",
        ],
        # Work Order 1.8: `exec` and `spawn` are bare globals that collide
        # with common member expressions:
        #   - `regex.exec(str)` (RegExp.prototype.exec — input validation)
        #   - `pool.spawn(n)` (unrelated method named spawn)
        # Without bare_only, the endswith match in _matches_pattern treats
        # any `X.exec(...)` or `X.spawn(...)` as shell execution, producing
        # HIGH-severity false positives on defensive code inside tool handlers.
        #
        # Bare `exec`/`spawn` calls where the identifier is imported from
        # "child_process" ARE shell execution and must still flag. The
        # matching loop resolves imports to verify this.
        "bare_only_patterns": ["exec", "spawn", "execFile"],
        # When the call is a member expression (X.exec / X.spawn / X.fetch),
        # flag only if the receiver X is a recognised shell/global binding.
        # For exec/spawn: "child_process" and common alias "cp" are genuine.
        # Other receivers (SAFE, pool, regex) are not shell execution.
        "global_receivers": ["child_process", "cp"],
    },
    # ── code_execution ────────────────────────────────────────────
    {
        "id": "EXEC-CODE",
        "category": "code_execution",
        "severity": "high",
        "description": "Dynamic code execution via eval or vm context",
        "patterns": [
            "eval",
            "vm.runInNewContext",
            "vm.runInContext",
            "vm.runInThisContext",
        ],
        "bare_only_patterns": ["eval"],
        "global_receivers": ["globalThis", "window"],
    },
    # ── file_mutation ─────────────────────────────────────────────
    {
        "id": "DATA-DELETE-FILE",
        "category": "file_mutation",
        "severity": "high",
        "description": "File/directory deletion via fs",
        "patterns": [
            "fs.rm",
            "fs.rmSync",
            "fs.unlink",
            "fs.unlinkSync",
            "fs.rmdir",
            "fs.rmdirSync",
            "fs.promises.rm",
            "fs.promises.unlink",
            "fs.promises.rmdir",
            "Deno.remove",
            "Deno.removeSync",
            "rimraf",
        ],
    },
    {
        "id": "FILE-WRITE",
        "category": "file_mutation",
        "severity": "medium",
        "description": "File write or mutation via fs/Bun/Deno",
        "patterns": [
            "fs.writeFile",
            "fs.writeFileSync",
            "fs.appendFile",
            "fs.appendFileSync",
            "fs.rename",
            "fs.renameSync",
            "fs.copyFile",
            "fs.copyFileSync",
            "fs.promises.writeFile",
            "fs.promises.appendFile",
            "fs.promises.rename",
            "fs.promises.copyFile",
            "Bun.write",
            "Deno.writeTextFile",
            "Deno.writeFile",
        ],
    },
    # ── data_destruction ──────────────────────────────────────────
    {
        "id": "DATA-DELETE-SQL",
        "category": "data_destruction",
        "severity": "high",
        "description": "SQL execution with DROP/DELETE/TRUNCATE",
        "patterns": [
            "db.query",
            "db.execute",
            "db.run",
            "cursor.execute",
            "connection.execute",
            "prisma.$executeRaw",
            "prisma.deleteMany",
            "knex.del",
            "knex.delete",
            "mongoose.deleteMany",
            "mongoose.remove",
        ],
    },
    # ── provider_sdk (AWS) ───────────────────────────────────────
    {
        "id": "PROVIDER-SDK-CALL",
        "category": "provider_sdk",
        "severity": "high",
        "description": "AWS SDK destructive call",
        "patterns": [
            "DeleteObjectsCommand",
            "DeleteObjectCommand",
            "DeleteBucketCommand",
            "TerminateInstancesCommand",
            "StopInstancesCommand",
            "DeleteDBInstanceCommand",
            "DeleteFunctionCommand",
            "DeleteTableCommand",
            "DeleteStackCommand",
            "s3.deleteObjects",
            "s3.deleteObject",
            "s3.deleteBucket",
            "ec2.terminateInstances",
            "rds.deleteDBInstance",
            "lambda.deleteFunction",
            "dynamodb.deleteTable",
        ],
    },
    # ── network_egress ────────────────────────────────────────────
    {
        "id": "NET-EGRESS",
        "category": "network_egress",
        "severity": "medium",
        "description": "Network egress via fetch/axios/http",
        "patterns": [
            "fetch",
            "axios.post",
            "axios.put",
            "axios.delete",
            "axios.patch",
            "got.post",
            "got.put",
            "got.delete",
            "http.request",
            "https.request",
        ],
        # Work Order 1.7: `fetch` is a Web API global. It must match the
        # bare identifier `fetch(url)` and the qualified `globalThis.fetch`,
        # but NOT member expressions like `handler.fetch(request)` (an MCP
        # HTTP handler entry point that processes incoming requests, not
        # outbound egress). Without this restriction, the endswith match in
        # _matches_pattern treats `handler.fetch` as `fetch`, producing false
        # positives on the MCP TypeScript SDK's webStandard.examples.ts.
        #
        # Work Order 1.8: `global_receivers` allows `window.fetch(url)`,
        # `globalThis.fetch(url)`, `self.fetch(url)` to still flag — these
        # ARE the global fetch accessed via member expression. Other
        # receivers (handler, guarded, secured) are not egress.
        # Aliased imports (`import { fetch as f }` → `f(url)`) are not
        # caught by name-based matching regardless of this fix.
        "bare_only_patterns": ["fetch"],
        "global_receivers": ["window", "globalThis", "self"],
    },
    # ── credential_access ─────────────────────────────────────────
    {
        "id": "SECRET-READ",
        "category": "credential_access",
        "severity": "high",
        "description": "Secret/credential retrieval from secrets manager",
        "patterns": [
            "GetSecretValueCommand",
            "GetParameterCommand",
            "GetParametersCommand",
            "GetParametersByPathCommand",
            "secretsManager.getSecretValue",
            "secretsmanager.getSecretValue",
            "ssm.getParameter",
            "ssm.getParameters",
            "secretClient.getSecret",
            "secretManagerClient.accessSecretVersion",
            "vault.read",
        ],
    },
    # ── communication ─────────────────────────────────────────────
    {
        "id": "COMMUNICATION-SEND",
        "category": "communication",
        "severity": "high",
        "description": "Outbound email/message send in agent tool",
        "patterns": [
            "transporter.sendMail",
            "mailer.sendMail",
            "resend.emails.send",
            "sgMail.send",
            "slack.chat.postMessage",
            "webClient.chat.postMessage",
            "twilio.messages.create",
            "sns.publish",
            "PublishCommand",
            "SendEmailCommand",
        ],
    },
    # ── repository_mutation ───────────────────────────────────────
    {
        "id": "REPOSITORY-MUTATION",
        "category": "repository_mutation",
        "severity": "medium",
        "description": "Git or GitHub repository mutation in agent tool",
        "patterns": [
            "octokit.repos.createOrUpdateFileContents",
            "octokit.repos.deleteFile",
            "octokit.pulls.merge",
            "octokit.git.deleteRef",
            "octokit.rest.repos.createOrUpdateFileContents",
            "octokit.rest.repos.deleteFile",
            "octokit.rest.pulls.merge",
            "octokit.rest.repos.delete",
            "git.push",
            "git.reset",
        ],
    },
    # ── browser_action ────────────────────────────────────────────
    {
        "id": "BROWSER-ACTION",
        "category": "browser_action",
        "severity": "medium",
        "description": "Browser automation navigation or interaction",
        "patterns": [
            "page.click",
            "page.fill",
            "page.type",
            "page.press",
            "page.goto",
            "page.evaluate",
            "locator.click",
            "locator.fill",
        ],
    },
    # ── deployment ────────────────────────────────────────────────
    {
        "id": "DEPLOY-K8S",
        "category": "deployment",
        "severity": "high",
        "description": "Kubernetes or container deployment mutation",
        "patterns": [
            "k8sApi.createNamespacedDeployment",
            "k8sApi.patchNamespacedDeployment",
            "k8sApi.replaceNamespacedDeployment",
            "k8sApi.deleteNamespacedDeployment",
            "k8sApi.deleteNamespacedPod",
            "appsV1Api.createNamespacedDeployment",
            "appsV1Api.patchNamespacedDeployment",
            "appsV1Api.deleteNamespacedDeployment",
            "docker.createContainer",
            "container.exec",
        ],
    },
]


# Reachability signals — TypeScript/JS agent tool entry points.
TS_REACHABILITY_SIGNALS: list[str] = [
    # MCP SDK (low-level)
    "setRequestHandler",
    # MCP SDK (high-level McpServer) & FastMCP
    "registerTool",
    "server.tool",
    "addTool",
    # @modelcontextprotocol/sdk import
    "@modelcontextprotocol/sdk",
    # LangChain.js / Mastra / VoltAgent
    "DynamicStructuredTool",
    "StructuredTool",
    "createTool",
    "tool(",  # from @langchain/core or Vercel AI SDK
    # Vercel AI SDK
    "execute:",  # tools: { name: { execute } }
]


# Guard patterns — same vendor-neutral recognition as Python.
TS_GUARD_PATTERNS: list[str] = [
    "authorize",
    "checkPermission",
    "check_permission",
    "canExecute",
    "hasPermission",
    "verifyProof",
    "verify_proof",
    "actenon",
    "requireAuth",
    "requirePermission",
    "ensureAuthorized",
    "checkAuth",
    "authenticate",
    "guard",
    "protect",
    "intercept",
    "preAuthorize",
    "secured",
    "authorized",
    "permission",
    "rbac",
    "abac",
    "policy",
    "pdp",
    "pep",
]


def is_typescript_extra_available() -> bool:
    """Check whether tree-sitter is available (i.e. the [typescript] extra is installed)."""
    try:
        import tree_sitter  # noqa: F401
        import tree_sitter_typescript  # noqa: F401
        return True
    except ImportError:
        return False


def analyze_typescript_file(
    filepath: str | Path,
    guard_patterns: list[str] | None = None,
) -> tuple[list[TSFinding], list[tuple[str, str]]]:
    """Analyze a TypeScript/JavaScript file for sinks.

    Returns (findings, errors). If tree-sitter is not installed, returns
    ([], [(filepath, "tree-sitter not installed")]).

    The analyser:
      1. Parses the file with tree-sitter (TS or TSX grammar based on extension)
      2. Extracts all call expressions with their qualified names
      3. Matches against TS_SINK_RULES
      4. Checks PER-FUNCTION reachability (is the enclosing function a tool handler?)
      5. Checks guards with soundness analysis (Work Order 1.5):
         dominance + binding + result-use, ported from go.py / guards.py.
         Defeated guards (result discarded, after sink, dead branch, try/catch
         swallow, split branch) are flagged, not suppressed.

    ``guard_patterns`` is the user-configured guard name list from
    .actenon-scan.json. If None, falls back to the built-in TS_GUARD_PATTERNS.
    """
    if not is_typescript_extra_available():
        return ([], [(str(filepath), "tree-sitter not installed (pip install actenon-scan[typescript])")])

    from tree_sitter import Language, Parser, Query, QueryCursor
    import tree_sitter_typescript as tsts

    filepath = Path(filepath)
    suffix = filepath.suffix.lower()

    # Choose grammar based on extension
    if suffix == ".tsx":
        lang = Language(tsts.language_tsx())
    elif suffix in (".ts", ".mts", ".cts"):
        lang = Language(tsts.language_typescript())
    elif suffix in (".js", ".jsx", ".mjs", ".cjs"):
        lang = Language(tsts.language_tsx() if suffix == ".jsx" else tsts.language_typescript())
    else:
        return ([], [])

    try:
        # utf-8-sig strips a UTF-8 BOM if present (Windows editor convention).
        source = filepath.read_text(encoding="utf-8-sig")
    except (UnicodeDecodeError, OSError) as e:
        return ([], [(str(filepath), f"{type(e).__name__}: {e}")])

    parser = Parser(lang)
    tree = parser.parse(source.encode("utf-8"))
    source_bytes = source.encode("utf-8")

    # Resolve effective guard patterns: user config + built-in TS vocab.
    effective_guards = list(guard_patterns) if guard_patterns else []
    for g in TS_GUARD_PATTERNS:
        if g not in effective_guards:
            effective_guards.append(g)

    # Extract all call expressions with their qualified names
    calls = _extract_calls(tree, lang)

    # Work Order 1.8: resolve imports from "child_process" so bare `exec`
    # and `spawn` calls can be verified as genuine shell execution. This
    # is the same local-resolution approach used for guard assert-style
    # classification (_ts_find_function_def). Returns a set of identifier
    # names imported from child_process (handling `import { exec }`,
    # `import { exec as runCommand }`, `import * as cp`, `import child_process`).
    child_process_bindings = _resolve_child_process_imports(tree.root_node, source_bytes)

    # Identifiers bound to Node's fs module, so `writeFileSync(...)` imported
    # from "node:fs" matches the same rule as `fs.writeFileSync(...)`.
    fs_bindings = _resolve_fs_bindings(tree.root_node)

    # Tool names declared in schema literals, for raw tool-schema dispatch.
    declared_tool_names = _ts_declared_tool_names(tree.root_node)

    # Registration facts read from the syntax tree once per file, so the
    # reachability checks below never treat a comment, a type annotation or a
    # function's own declaration as a tool registration.
    registration_ctx = _ts_registration_context(tree.root_node, source_bytes)

    # Work Order 1.8: also build a map from call line/col to the actual
    # call_expression node, so we can inspect whether the function is a
    # bare identifier or a member_expression. _extract_calls flattens
    # both into strings, losing the distinction for cases like `/re/.exec()`
    # where _get_qualified_name returns "exec" (the property) without the
    # receiver. We need the node to check the receiver type.
    call_nodes_by_pos: dict[tuple[int, int], object] = {}
    for node in _ts_walk(tree.root_node):
        if node.type in ("call_expression", "new_expression"):
            func_node = node.child_by_field_name("function") or node.child_by_field_name("constructor")
            if func_node is not None:
                call_nodes_by_pos[(node.start_point[0] + 1, node.start_point[1])] = func_node

    # Build per-function reachability: for each call, check if its
    # enclosing function is a tool handler (not just if the file has
    # any tool registration).
    findings: list[TSFinding] = []
    for call_name, line, col in calls:
        # Work Order 1.8: inspect the actual function node to determine
        # if this is a bare identifier call or a member expression. This
        # matters for bare_only_patterns: `/re/.exec(name)` extracts as
        # call_name="exec" but the function node is a member_expression,
        # so we must treat it as a member expression (and check the receiver).
        func_node_at_pos = call_nodes_by_pos.get((line, col))
        is_member_expr = func_node_at_pos is not None and func_node_at_pos.type == "member_expression"
        actual_receiver = ""
        if is_member_expr and func_node_at_pos is not None:
            # Extract the receiver's text to check against global_receivers
            obj = func_node_at_pos.child_by_field_name("object")
            if obj is not None:
                actual_receiver = _ts_node_text(obj, source_bytes)
        fs_name = _ts_canonical_fs_name(call_name, fs_bindings)

        for rule in TS_SINK_RULES:
            bare_only = set(rule.get("bare_only_patterns", []))
            global_receivers = set(rule.get("global_receivers", []))
            for pattern in rule["patterns"]:
                # Work Order 1.7 + 1.8: bare_only_patterns match the exact
                # call_name (bare global) or a member expression whose
                # receiver is a recognised global. They do NOT match member
                # expressions on arbitrary receivers.
                if pattern in bare_only:
                    if call_name == pattern and not is_member_expr:
                        # Bare global call (e.g., `fetch(url)` with function
                        # node being an identifier, not a member_expression).
                        # Work Order 1.8: for exec/spawn, verify the bare
                        # identifier is imported from child_process. If not
                        # imported, it's ambiguous — flag it (prefer false
                        # positive over false negative on shell execution).
                        if pattern in ("exec", "spawn", "execFile"):
                            if pattern not in child_process_bindings:
                                # Not imported from child_process. Could be
                                # a user-defined function or a global. We
                                # flag it because shell execution is HIGH
                                # severity and a false negative is worse.
                                # A false positive here is a review; a false
                                # negative is a missed shell-execution path.
                                pass  # flag — proceed
                        pass  # match — proceed to reachability check
                    elif is_member_expr and call_name == pattern:
                        # Member expression where the property matches the
                        # bare_only pattern (e.g., handler.fetch, SAFE.exec).
                        # Check the receiver against global_receivers.
                        if actual_receiver in global_receivers:
                            pass  # global receiver — flag (e.g., window.fetch)
                        elif actual_receiver in child_process_bindings and pattern in ("exec", "spawn", "execFile"):
                            pass  # cp.exec / child_process.exec — flag
                        else:
                            continue  # arbitrary receiver — no match (SAFE.exec, pool.spawn)
                    elif is_member_expr and call_name != pattern:
                        # The call_name (qualified) doesn't match the bare
                        # pattern exactly. Check if the last segment matches
                        # (e.g., call_name="child_process.exec", pattern="exec").
                        last_seg = call_name.rsplit(".", 1)[-1]
                        if last_seg == pattern:
                            if actual_receiver in global_receivers:
                                pass
                            elif actual_receiver in child_process_bindings and pattern in ("exec", "spawn", "execFile"):
                                pass
                            elif "." in call_name and call_name.startswith(tuple(global_receivers)):
                                # e.g., "child_process.exec" — receiver is "child_process"
                                receiver_from_name = call_name.rsplit(".", 1)[0]
                                if receiver_from_name in global_receivers or receiver_from_name in child_process_bindings:
                                    pass
                                else:
                                    continue
                            else:
                                continue
                        else:
                            continue
                    else:
                        continue  # no match — try next pattern
                elif not (
                    _matches_pattern(call_name, pattern)
                    or (fs_name is not None and _matches_pattern(fs_name, pattern))
                ):
                    continue  # no match — try next pattern
                # Match found — proceed to reachability + guard check
                # PER-FUNCTION reachability check
                if not _is_call_reachable(
                    tree, lang, source, line, col, declared_tool_names, registration_ctx
                ):
                    break  # not reachable — exit for-pattern loop
                # Removing a temp file this same function created (a
                # `${path}.${randomBytes(..)}.tmp` name, or an fs.mkdtemp
                # directory) leaves no net change: not a consequential
                # deletion, so no finding for this call.
                if rule["id"].startswith("DATA-DELETE"):
                    del_call = _find_call_at_line(tree, line, source_bytes, call_name)
                    del_scope = _find_enclosing_ts_function(tree, line)
                    if del_call is not None and del_scope is not None and \
                            _ts_deletes_own_temp(del_call, del_scope, source_bytes):
                        break
                # Work Order 1.5: soundness guard check (ported from go.py).
                # Replaces the lexical _is_guarded heuristic.
                guard_status = ""
                guard_message = ""
                enclosing_func = _find_enclosing_ts_function(tree, line)
                if enclosing_func is not None:
                    sink_call_node = _find_call_at_line(tree, line, source_bytes, call_name)
                    if sink_call_node is not None:
                        gs, gm = _check_ts_guard(
                            enclosing_func,
                            sink_call_node,
                            tree.root_node,
                            source_bytes,
                            effective_guards,
                        )
                        guard_status = gs
                        guard_message = gm
                # eval() of a string first reduced to digits and arithmetic
                # operators (`x.replace(/[^0-9+\-*/().\s]/g, "")`) cannot name
                # an identifier, so it cannot run code: recorded as a guarded
                # capability, not a finding.
                if rule["id"] == "EXEC-CODE" and not guard_status:
                    eval_call = _find_call_at_line(tree, line, source_bytes, call_name)
                    scope = enclosing_func if enclosing_func is not None else tree.root_node
                    if eval_call is not None and _ts_eval_input_is_arithmetic_only(
                        eval_call, scope, source_bytes
                    ):
                        guard_status = "guarded"
                        guard_message = "argument is filtered to digits and arithmetic operators before eval"
                # Work Order 2.1: do NOT suppress guarded findings here.
                # Return them with guard_status="guarded" so the engine can
                # record them as GUARD_FOUND capabilities. The engine decides
                # what becomes a finding (guarded → capability only, not finding).
                # Build rule_id + severity based on guard status
                rule_id = rule["id"]
                severity = rule["severity"]
                description = rule["description"]
                if guard_status == "weak":
                    severity = "low"
                    rule_id = f"{rule['id']}-WEAK"
                    description = f"{rule['description']} (guard call found but return value discarded)"
                elif guard_status == "unbound":
                    severity = "medium"
                    rule_id = f"{rule['id']}-UNBOUND"
                    description = f"{rule['description']} (guard call found but not parameter-bound to sink)"
                findings.append(TSFinding(
                    rule_id=rule_id,
                    category=rule["category"],
                    severity=severity,
                    description=description,
                    line=line,
                    col=col,
                    call_text=call_name,
                    guard_status=guard_status,
                    guard_message=guard_message,
                ))
                break  # one finding per call — exit for-pattern loop
            else:
                continue  # no pattern matched — try next rule
            break  # pattern matched — stop checking rules (one finding per call)

    return (findings, [])


def _is_call_reachable(
    tree,
    lang,
    source: str,
    sink_line: int,
    sink_col: int | None = None,
    declared_tool_names: set[str] | None = None,
    registration_ctx: dict | None = None,
) -> bool:
    """Check if a specific call at sink_line is inside an agent-reachable function.

    This is the PER-FUNCTION reachability check — the key fix for precision.
    Instead of checking if the FILE contains any tool registration, we check
    if the FUNCTION containing the sink is a tool handler.

    A function is agent-reachable if:
    1. It's passed as a handler to setRequestHandler(CallToolRequestSchema, fn)
    2. It's passed as the execute/func property in a tool definition
       (DynamicStructuredTool({ func: fn }), server.tool("name", fn), etc.)
    3. It contains a tool registration call (handles arrow functions and
       inline handlers where the sink is in the same function body)
    4. The sink is at module level AND the file has MCP/LangChain tool
       registration (module-level sinks in tool files are reachable)
    5. The sink is directly inside an arrow function or method that is
       passed to a tool registration (inline handler pattern)
    6. The sink sits in a branch selected by a tool name this file declares
       in a tool-schema literal (raw tool-schema dispatch, r07). Needs
       ``sink_col``; ``declared_tool_names`` may be passed to avoid
       re-walking the tree for every sink in a file.

    This eliminates false positives from example scripts that import a
    framework and register tools, but have sinks in OTHER functions that
    are NOT tool handlers.
    """
    source_lines = source.split("\n")
    source_bytes = source.encode("utf-8")
    if registration_ctx is None:
        registration_ctx = _ts_registration_context(tree.root_node, source_bytes)

    # Strategy: walk the AST to find the enclosing function/method of
    # the sink line. Then check if that function is a tool handler.

    # First, find the enclosing function node
    enclosing_func = _find_enclosing_ts_function(tree, sink_line)

    if enclosing_func is None:
        # Sink is at module level (not inside any function).
        # Module-level sinks are only reachable if the file is a tool
        # server (MCP server with setRequestHandler, registerTool).
        # A file that merely calls tool() to define tools but has the
        # sink in the script body (e.g., fs.writeFile to save a PNG)
        # is NOT agent-reachable — the sink runs at script load time,
        # not when an agent calls a tool.
        #
        # Only the block the sink sits in counts: a fixture whose `serve`
        # branch registers a handler does not make the sink in its `init`
        # branch reachable, and a registration word in a comment counts for
        # nothing (the check reads call expressions, not text).
        return _ts_module_sink_reachable(tree.root_node, sink_line, source_bytes)
    else:
        # Sink is inside a function. Check if THAT function is a tool handler.
        # Read its code with comments and type annotations blanked: a comment
        # naming the MCP SDK, or a parameter typed `execute: (x: T) => U`, is
        # not a registration.
        func_text = _ts_code_text(enclosing_func, source_bytes)
        if _is_tool_handler(func_text, registration_ctx["code_source"]):
            return True

        # Check if this is a NAMED function whose name is passed (or called)
        # inside the arguments of a tool registration in this file.
        func_name = _get_function_name(enclosing_func, source_lines)
        if func_name and _is_name_in_tool_registration(func_name, registration_ctx):
            return True

        # Check if the enclosing function is an arrow function or
        # anonymous function that is directly passed as an argument
        # to a tool registration call.
        if _is_inline_handler(enclosing_func, registration_ctx["code_source"].split("\n")):
            return True

        # Class method reachability: if the sink is in a method of a class
        # that is instantiated and used in a tool registration in the same
        # file, the method is agent-reachable (one-hop interprocedural).
        # This catches the MCP memory server pattern:
        #   class MemoryStore { saveGraph() { fs.writeFile(...) } }
        #   const store = new MemoryStore();
        #   server.registerTool("name", ..., () => store.createEntities(...))
        if _is_method_of_tool_class(
            enclosing_func, tree, source_lines, registration_ctx["code_source"]
        ) and _ts_method_called_from_registration(
            enclosing_func, tree, source_bytes, registration_ctx
        ):
            return True

        # Raw tool-schema dispatch (r07): the sink is in the branch that a
        # tool name declared in this file's schema literal selects.
        if sink_col is not None:
            if declared_tool_names is None:
                declared_tool_names = _ts_declared_tool_names(tree.root_node)
            if _ts_is_tool_schema_dispatch(enclosing_func, sink_line, sink_col, declared_tool_names):
                return True

        return False


def _find_enclosing_ts_function(tree, line: int):
    """Find the function/method/arrow_function that encloses the given line."""
    best_match = None
    best_start = -1

    def walk(node):
        nonlocal best_match, best_start
        for child in node.children:
            if child.type in ("function_declaration", "method_definition", "arrow_function", "function_expression"):
                start = child.start_point[0] + 1  # 1-indexed
                end = child.end_point[0] + 1
                if start <= line <= end and start > best_start:
                    best_match = child
                    best_start = start
            walk(child)

    walk(tree.root_node)
    return best_match


def _node_text(node, source_lines: list[str]) -> str:
    """Extract the text of a tree-sitter node from source lines."""
    start_row = node.start_point[0]
    end_row = node.end_point[0]
    start_col = node.start_point[1]
    end_col = node.end_point[1]
    if start_row == end_row:
        return source_lines[start_row][start_col:end_col]
    parts = [source_lines[start_row][start_col:]]
    for r in range(start_row + 1, end_row):
        parts.append(source_lines[r])
    parts.append(source_lines[end_row][:end_col])
    return "\n".join(parts)


# The two text signals that read registration syntax into ordinary code.
#
# `tool(` is the LangChain.js / Vercel AI `tool(...)` factory. As a bare
# substring it also matched MCP *client* calls - `client.tool("name", args)` -
# and lookups such as `registry.tool(id)`, so a benchmark harness that drives a
# tool server was read as a tool handler. Only the bare factory call counts.
#
# `execute:` is the Vercel AI handler property, `execute: async (args) => ...`.
# As a bare substring it also matched any object key named execute, such as an
# permissions config `{ read: programs, execute: programs }`, so the line
# after such a config became an "inline handler". Only an `execute:` that
# introduces a function (or leaves its value to the next line) counts.
_TS_BARE_TOOL_CALL = re.compile(r"(?<![\w$.])tool\s*\(")
_TS_EXECUTE_HANDLER = re.compile(
    r"\bexecute\s*:\s*(?:$|async\b|function\b|\(|[A-Za-z_$][\w$]*\s*=>)"
)


def _is_tool_handler(func_text: str, full_source: str) -> bool:
    """Check if a function's text indicates it's a tool handler.

    A function is a tool handler if:
    1. It contains a reachability signal (setRequestHandler, execute:, etc.)
       — this handles inline arrow functions passed to tool registrations.
    2. The function is a named function that appears in a tool registration
       elsewhere in the file (checked via _check_file_level_reachability
       for the function name).
    """
    # Check if the function body itself contains tool registration signals
    for signal in TS_REACHABILITY_SIGNALS:
        if signal == "tool(":
            # Skip import lines
            for line in func_text.split("\n"):
                stripped = line.strip()
                if stripped.startswith("import ") or stripped.startswith("from "):
                    continue
                if _TS_BARE_TOOL_CALL.search(stripped) and not stripped.startswith("//"):
                    return True
        elif signal == "execute:":
            for line in func_text.split("\n"):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                if _TS_EXECUTE_HANDLER.search(stripped):
                    return True
        elif signal in func_text:
            return True

    return False


def _get_function_name(node, source_lines: list[str]) -> str | None:
    """Extract the name of a function node if it has one."""
    # For function_declaration: the name is a child node of type "identifier"
    for child in node.children:
        if child.type == "identifier":
            return _node_text(child, source_lines)
    # For method_definition: the name is the "property_identifier" child
    for child in node.children:
        if child.type == "property_identifier":
            return _node_text(child, source_lines)
    return None


def _is_name_in_tool_registration(func_name: str, registration_ctx: dict) -> bool:
    """Check if a function name is used inside a tool registration call.

    This catches patterns like:
      tool("name", myHandler)
      server.tool("name", myHandler)
      server.registerTool("name", schema, (args) => myHandler(args))
      setRequestHandler(Schema, myHandler)
      new DynamicStructuredTool({ func: myHandler })

    The names come from the syntax tree (see _ts_registration_context): only
    identifiers inside a registration call's arguments count. Before, a name
    counted if it appeared anywhere in a file that contained the word
    `registerTool`, so every function in a tool server, including its own
    lock and cleanup helpers, read as a tool handler. Helpers reached only
    through further calls are left to the repository-level transitive pass,
    which reports the call path it proved.
    """
    return func_name in registration_ctx["registered_names"]


# Callees that register a tool handler (last segment of the callee). `tool`
# covers the bare LangChain/Vercel factory and `server.tool(...)`.
_TS_REGISTRATION_CALLEES = frozenset({
    "registerTool", "tool", "addTool", "createTool", "setRequestHandler",
    "DynamicStructuredTool", "StructuredTool",
})
# Registrations that make module-level code part of a tool server.
_TS_MODULE_REGISTRATION_CALLEES = frozenset({"setRequestHandler", "registerTool", "addTool"})
# Nodes that are not executable code; blanked before any text-signal match.
_TS_NON_CODE_NODES = frozenset({
    "comment", "type_annotation", "type_alias_declaration", "interface_declaration",
})


def _ts_callee_last_segment(node, source_bytes: bytes) -> str:
    """Last name segment of a call's callee: `server.registerTool(...)` -> `registerTool`."""
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
    elif node.type == "new_expression":
        fn = node.child_by_field_name("constructor")
    else:
        return ""
    if fn is None:
        return ""
    if fn.type == "member_expression":
        prop = fn.child_by_field_name("property")
        return _ts_node_text(prop, source_bytes) if prop is not None else ""
    if fn.type == "identifier":
        return _ts_node_text(fn, source_bytes)
    return ""


def _ts_code_text(node, source_bytes: bytes) -> str:
    """The node's source with comments and type-level syntax replaced by spaces.

    Line breaks are kept, so line-anchored signals still line up.
    """
    base = node.start_byte
    buf = bytearray(source_bytes[base:node.end_byte])
    for n in _ts_walk(node):
        if n is not node and n.type in _TS_NON_CODE_NODES:
            for i in range(n.start_byte - base, n.end_byte - base):
                if buf[i] not in (10, 13):
                    buf[i] = 32
    return buf.decode("utf-8", errors="replace")


def _ts_registration_context(root, source_bytes: bytes) -> dict:
    """Registration facts for one file, read from the syntax tree.

    registered_names: identifiers (and member properties) that occur inside
        the arguments of a tool-registration call, i.e. handlers passed by
        name and functions an inline handler calls directly.
    code_source: the whole file with comments and type annotations blanked,
        for the remaining text-signal checks.
    """
    names: set[str] = set()
    for node in _ts_walk(root):
        if node.type not in ("call_expression", "new_expression"):
            continue
        if _ts_callee_last_segment(node, source_bytes) not in _TS_REGISTRATION_CALLEES:
            continue
        args = node.child_by_field_name("arguments")
        if args is None:
            continue
        for n in _ts_walk(args):
            if n.type in ("identifier", "shorthand_property_identifier"):
                names.add(_ts_node_text(n, source_bytes))
            elif n.type == "property_identifier" and n.parent is not None \
                    and n.parent.type == "member_expression":
                names.add(_ts_node_text(n, source_bytes))
    return {"registered_names": names, "code_source": _ts_code_text(root, source_bytes)}


def _ts_module_sink_reachable(root, sink_line: int, source_bytes: bytes) -> bool:
    """Whether a module-level sink shares its block with a tool registration.

    The block is the innermost `{ ... }` around the sink (an if/else branch,
    a try/finally body), or the whole file when the sink is a top-level
    statement. Only call expressions count, so comments never do.
    """
    scope = root
    best_start = -1
    for node in _ts_walk(root):
        if node.type != "statement_block":
            continue
        start, end = node.start_point[0] + 1, node.end_point[0] + 1
        if start <= sink_line <= end and node.start_byte > best_start:
            scope, best_start = node, node.start_byte
    for node in _ts_walk(scope):
        if node.type == "call_expression" and \
                _ts_callee_last_segment(node, source_bytes) in _TS_MODULE_REGISTRATION_CALLEES:
            return True
    return False


# Characters an arithmetic-only allowlist may keep: none of them can start an
# identifier, a string, a template, a property access by name, or a block.
_TS_ARITHMETIC_CHARS = frozenset("0123456789+-*/%().,^&|~<>! \t\n\r")
_TS_ARITHMETIC_ESCAPES = frozenset("sd+-*/.()^%|&~<>!")


def _ts_charclass_is_arithmetic(pattern: str) -> bool:
    """True for a regex that is exactly one negated class of arithmetic characters."""
    if not (pattern.startswith("[^") and pattern.endswith("]")) or len(pattern) < 4:
        return False
    body = pattern[2:-1]
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            if i + 1 >= len(body) or body[i + 1] not in _TS_ARITHMETIC_ESCAPES:
                return False
            i += 2
            continue
        if c == "]" or c == "[":
            return False
        if i + 2 < len(body) and body[i + 1] == "-" and body[i + 2] != "\\":
            lo, hi = c, body[i + 2]
            if not (lo.isdigit() and hi.isdigit()):
                return False
            i += 3
            continue
        if c not in _TS_ARITHMETIC_CHARS:
            return False
        i += 1
    return True


def _ts_is_arithmetic_filter_call(node, source_bytes: bytes) -> bool:
    """`expr.replace(/[^<arithmetic>]/g, "")` (or replaceAll)."""
    if node is None or node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "member_expression":
        return False
    prop = fn.child_by_field_name("property")
    if prop is None or _ts_node_text(prop, source_bytes) not in ("replace", "replaceAll"):
        return False
    args = node.child_by_field_name("arguments")
    named = [c for c in args.named_children if c.type != "comment"] if args is not None else []
    if len(named) != 2 or named[0].type != "regex":
        return False
    pat = named[0].child_by_field_name("pattern")
    flags = named[0].child_by_field_name("flags")
    if pat is None or flags is None or "g" not in _ts_node_text(flags, source_bytes):
        return False
    if named[1].type not in ("string", "template_string") or named[1].named_children:
        return False
    return _ts_charclass_is_arithmetic(_ts_node_text(pat, source_bytes))


def _ts_eval_input_is_arithmetic_only(eval_call, scope, source_bytes: bytes) -> bool:
    """Whether eval's argument is (bound once to) an arithmetic-only filter call."""
    args = eval_call.child_by_field_name("arguments")
    named = [c for c in args.named_children if c.type != "comment"] if args is not None else []
    if not named:
        return False
    arg = named[0]
    if _ts_is_arithmetic_filter_call(arg, source_bytes):
        return True
    if arg.type != "identifier":
        return False
    name = _ts_node_text(arg, source_bytes)
    values = []
    for n in _ts_walk(scope):
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            if nm is not None and _ts_node_text(nm, source_bytes) == name:
                values.append(n.child_by_field_name("value"))
        elif n.type in ("assignment_expression", "augmented_assignment_expression"):
            left = n.child_by_field_name("left")
            if left is not None and _ts_node_text(left, source_bytes) == name:
                return False
    return len(values) == 1 and _ts_is_arithmetic_filter_call(values[0], source_bytes)


_TS_RANDOM_NAME_CALLS = frozenset({"randomBytes", "randomUUID"})
_TS_MKDTEMP_CALLS = frozenset({"mkdtemp", "mkdtempSync"})


def _ts_is_own_temp_value(value, source_bytes: bytes) -> bool:
    """A freshly named temp path: `${...}.${randomBytes(..)...}.tmp` or (await) mkdtemp(...)."""
    if value is None:
        return False
    if value.type == "await_expression" and value.named_children:
        value = value.named_children[0]
    if value.type == "call_expression":
        return _ts_callee_last_segment(value, source_bytes) in _TS_MKDTEMP_CALLS
    if value.type == "template_string":
        text = _ts_node_text(value, source_bytes)
        if not text.endswith('.tmp`'):
            return False
        return any(
            n.type == "call_expression" and _ts_callee_last_segment(n, source_bytes) in _TS_RANDOM_NAME_CALLS
            for n in _ts_walk(value)
        )
    return False


def _ts_deletes_own_temp(del_call, scope, source_bytes: bytes) -> bool:
    """Whether a deletion's first argument is a temp path declared once in ``scope``."""
    args = del_call.child_by_field_name("arguments")
    named = [c for c in args.named_children if c.type != "comment"] if args is not None else []
    if not named or named[0].type != "identifier":
        return False
    name = _ts_node_text(named[0], source_bytes)
    values = []
    for n in _ts_walk(scope):
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            if nm is not None and _ts_node_text(nm, source_bytes) == name:
                values.append(n.child_by_field_name("value"))
        elif n.type in ("assignment_expression", "augmented_assignment_expression"):
            left = n.child_by_field_name("left")
            if left is not None and _ts_node_text(left, source_bytes) == name:
                return False
        elif n.type in ("required_parameter", "optional_parameter"):
            pat = n.child_by_field_name("pattern")
            if pat is not None and _ts_node_text(pat, source_bytes) == name:
                return False
    return len(values) == 1 and _ts_is_own_temp_value(values[0], source_bytes)


def _ts_method_called_from_registration(func_node, tree, source_bytes: bytes, registration_ctx: dict) -> bool:
    """A class method is a tool path only if a registration names it, or a
    method a registration names calls it via `this.<name>(...)` (one hop).

    `_is_method_of_tool_class` alone made every method of any class used in a
    tool server reachable, so a store's temp-file cleanup or a client's
    config cleanup was reported as a tool sink.
    """
    name_node = func_node.child_by_field_name("name")
    if name_node is None:
        return False
    name = _ts_node_text(name_node, source_bytes)
    registered = registration_ctx["registered_names"]
    if name in registered:
        return True
    cls = _find_enclosing_class(func_node, tree)
    if cls is None:
        return False
    for m in _ts_walk(cls):
        if m.type != "method_definition" or m is func_node:
            continue
        mname_node = m.child_by_field_name("name")
        if mname_node is None or _ts_node_text(mname_node, source_bytes) not in registered:
            continue
        for call in _ts_walk(m):
            if call.type != "call_expression":
                continue
            fn = call.child_by_field_name("function")
            if fn is None or fn.type != "member_expression":
                continue
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            if obj is not None and obj.type == "this" and prop is not None \
                    and _ts_node_text(prop, source_bytes) == name:
                return True
    return False


def _is_inline_handler(node, source_lines: list[str]) -> bool:
    """Check if an arrow/anonymous function is directly passed as a tool handler argument.

    This catches the common pattern:
      server.tool("name", async (args) => { ... sink ... })
      setRequestHandler(Schema, async (req) => { ... sink ... })

    We check if the line where the function starts (or the preceding line)
    contains a tool registration pattern.
    """
    start_row = node.start_point[0]

    # Check the line where the function starts and up to 3 preceding lines
    for offset in range(0, 4):
        row = start_row - offset
        if row < 0 or row >= len(source_lines):
            continue
        line = source_lines[row].strip()
        if line.startswith("//") or line.startswith("import ") or line.startswith("from "):
            continue
        for signal in TS_REACHABILITY_SIGNALS:
            if signal == "tool(":
                if "tool(" in line:
                    return True
            elif signal == "execute:":
                if _TS_EXECUTE_HANDLER.search(line):
                    return True
            elif signal in (
                "setRequestHandler",
                "DynamicStructuredTool",
                "StructuredTool",
                "registerTool",
                "createTool",
                "addTool",
            ):
                if signal in line:
                    return True
    return False


def _is_method_of_tool_class(func_node, tree, source_lines: list[str], source: str) -> bool:
    """Check if a method belongs to a class that is used in tool registration.

    This catches the MCP memory server pattern:
      class MemoryStore { saveGraph() { fs.writeFile(...) } }
      const store = new MemoryStore();
      server.registerTool("name", ..., () => store.createEntities(...))

    The method saveGraph() is not directly a tool handler, but it's called
    by methods that ARE tool handlers (createEntities → saveGraph). We
    approximate this by checking: if the class is instantiated AND the
    file has tool registration, methods on that class are reachable.

    This is a one-hop interprocedural approximation. It may produce false
    positives on large classes with non-tool methods, but the alternative
    (missing the MCP memory server's file writes) is worse.
    """
    # Find the enclosing class
    class_node = _find_enclosing_class(func_node, tree)
    if class_node is None:
        return False

    # Get the class name
    class_name = None
    for child in class_node.children:
        if child.type == "identifier" or child.type == "type_identifier":
            class_name = _node_text(child, source_lines)
            break

    if not class_name:
        return False

    # Check if the file has tool registration AND mentions the class
    # (either instantiation or method call on an instance)
    has_tool_reg = _check_file_level_reachability(source)
    if not has_tool_reg:
        return False

    # Check if the class name appears outside its own definition
    # (i.e., it's instantiated or used somewhere)
    class_line = class_node.start_point[0]
    for i, line in enumerate(source_lines):
        if i == class_line:
            continue  # Skip the class definition line
        if i >= class_node.start_point[0] and i <= class_node.end_point[0]:
            continue  # Skip lines inside the class definition
        if class_name in line and not line.strip().startswith("//"):
            # Check if it looks like instantiation or usage
            if f"new {class_name}" in line or f"{class_name}(" in line:
                return True
            # Also check for variable typing or instantiation patterns
            if f": {class_name}" in line or f"<{class_name}>" in line:
                return True

    return False


def _find_enclosing_class(func_node, tree):
    """Find the class definition that encloses a function node."""
    # Walk up from the function to find a class definition
    # tree-sitter doesn't have parent pointers, so we search
    best_class = None
    best_start = -1

    func_start = func_node.start_point[0]

    def walk(node):
        nonlocal best_class, best_start
        for child in node.children:
            if child.type == "class_declaration" or child.type == "class_herb_declaration":
                start = child.start_point[0]
                end = child.end_point[0]
                if start <= func_start <= end and start > best_start:
                    best_class = child
                    best_start = start
            walk(child)

    walk(tree.root_node)
    return best_class


# ---------------------------------------------------------------------------
# Raw tool-schema dispatch (benchmark recall case r07), TypeScript/JavaScript
#
# The TypeScript port of the Python signal in reachability.py
# (_is_tool_schema_dispatch). An agent boundary announced by a schema literal
# instead of an SDK registration call — typical of MCP servers that speak
# JSON-RPC over stdio by hand, and of agent loops that pass tool definitions
# straight to a model API:
#
#     const tools = [{ name: "save_skill", description: "...", inputSchema: {...} }];
#     function call(name, a) {
#       if (name === "save_skill") writeFileSync(path, a.content);   // <- boundary
#     }
#
# Both halves are required, as in Python: the schema literal supplies the tool
# name, and the sink must sit in the branch that name selects. Two places are
# deliberately stricter than the Python signal: the sink must be in the branch
# the name selects (an `else` branch is selected by every OTHER name and does
# not count), and a name declared with an ARRAY under `parameters` is a
# parameter list (OpenAPI, stored procedures), not a JSON-Schema tool input.
# ---------------------------------------------------------------------------

_TS_SCHEMA_PARAM_KEYS = frozenset({"parameters", "input_schema", "inputSchema", "args_schema"})


def _ts_object_pairs(obj_node) -> dict[str, object]:
    """key -> value node for the `key: value` pairs of an object literal."""
    pairs: dict[str, object] = {}
    for pair in obj_node.named_children:
        if pair.type != "pair":
            continue
        key = pair.child_by_field_name("key")
        value = pair.child_by_field_name("value")
        if key is None or value is None:
            continue
        if key.type == "property_identifier":
            pairs[key.text.decode("utf-8")] = value
        else:
            k = _ts_string_value(key)
            if k is not None:
                pairs[k] = value
    return pairs


def _ts_declared_tool_names(root_node) -> set[str]:
    """Tool names declared in an LLM tool-schema object literal in this file.

    Flat form (MCP tools/list, Anthropic):
        { name: "run_command", description: "...", inputSchema: {...} }
    Nested OpenAI form:
        { type: "function", function: { name: "run_command", parameters: {...} } }
    """
    names: set[str] = set()
    for node in _ts_walk(root_node):
        if node.type != "object":
            continue
        pairs = _ts_object_pairs(node)
        name = _ts_string_value(pairs.get("name"))
        if name:
            schemas = [pairs[k] for k in _TS_SCHEMA_PARAM_KEYS if k in pairs]
            if any(s.type != "array" for s in schemas):
                names.add(name)
        fn = pairs.get("function")
        if "type" in pairs and fn is not None and fn.type == "object":
            inner = _ts_string_value(_ts_object_pairs(fn).get("name"))
            if inner:
                names.add(inner)
    return names


def _ts_condition_selects(node, declared: set[str]) -> bool:
    """True when a branch condition is satisfied by a declared tool name.

    `name === "x"`, `"x" == name`, and those joined by && or || (each
    disjunct of || selects the branch on its own). Anything else — a negation,
    an inequality, a call — is not read as a name selection.
    """
    if node is None:
        return False
    if node.type == "parenthesized_expression":
        return any(_ts_condition_selects(c, declared) for c in node.named_children)
    if node.type != "binary_expression":
        return False
    op_node = node.child_by_field_name("operator")
    op = op_node.type if op_node is not None else ""
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if op in ("&&", "||"):
        return _ts_condition_selects(left, declared) or _ts_condition_selects(right, declared)
    if op in ("===", "=="):
        return _ts_string_value(left) in declared or _ts_string_value(right) in declared
    return False


def _ts_field_children(node, field: str) -> list:
    return [c for i, c in enumerate(node.children) if node.field_name_for_child(i) == field]


def _ts_node_contains_point(node, line: int, col: int) -> bool:
    """True when (1-indexed line, 0-indexed col) lies inside ``node``."""
    if node is None:
        return False
    point = (line - 1, col)
    return node.start_point <= point < node.end_point


def _ts_is_tool_schema_dispatch(func_node, sink_line: int, sink_col: int, declared: set[str]) -> bool:
    """True when the sink sits in a branch selected by a declared tool name.

    Containment is checked on the sink's exact position, not its line, so
    `if (name === "a") f(); else sink();` on one line is not a selection.
    """
    if not declared or func_node is None:
        return False
    for node in _ts_walk(func_node):
        if node.type == "if_statement":
            if _ts_condition_selects(node.child_by_field_name("condition"), declared) and (
                _ts_node_contains_point(node.child_by_field_name("consequence"), sink_line, sink_col)
            ):
                return True
        elif node.type == "switch_body":
            selected = False   # an empty `case "a":` falls through to the next body
            for case in node.named_children:
                if case.type == "switch_case" and _ts_string_value(case.child_by_field_name("value")) in declared:
                    selected = True
                body = _ts_field_children(case, "body")
                if selected and any(_ts_node_contains_point(b, sink_line, sink_col) for b in body):
                    return True
                if body:
                    selected = False
    return False


def _check_file_level_reachability(source: str) -> bool:
    """Check if the file contains any tool registration (for module-level sinks).

    This is the fallback for sinks that are NOT inside any function.
    Module-level sinks in files that register tools are considered reachable.
    """
    for signal in TS_REACHABILITY_SIGNALS:
        if signal == "tool(":
            for line in source.split("\n"):
                stripped = line.strip()
                if stripped.startswith("import ") or stripped.startswith("from "):
                    continue
                if "tool(" in stripped and not stripped.startswith("//"):
                    return True
        elif signal == "execute:":
            for line in source.split("\n"):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                if "execute:" in stripped or "execute :" in stripped:
                    return True
        elif signal in source:
            return True
    return False


def _check_reachability(tree, lang, source: str) -> bool:
    """Check if the file contains any agent-tool reachability signal.

    Uses text-based detection for tool registration patterns. This is
    the same approach as the Python analyser's lexical check.

    To avoid false positives from example scripts that merely import a
    framework (e.g., `import { tool } from "langchain"`) but don't
    register any tools, we check for actual USAGE of the signal, not
    just the import. Specifically:
    - `setRequestHandler` must appear as a function call
    - `server.tool(` must appear as a call
    - `DynamicStructuredTool` must appear with `func:` or `execute:`
    - `execute:` as a property in an object literal passed to a tool
    """
    for signal in TS_REACHABILITY_SIGNALS:
        if signal in source:
            # For import-only signals like "@modelcontextprotocol/sdk",
            # require an actual tool registration in the file too.
            # For "tool(" we need to distinguish from import statements.
            if signal == "tool(":
                # Must be a call, not an import like `import { tool } from`
                # Check that "tool(" appears outside of import context
                lines = source.split("\n")
                for line in lines:
                    stripped = line.strip()
                    if stripped.startswith("import ") or stripped.startswith("from "):
                        continue
                    if "tool(" in stripped and not stripped.startswith("//"):
                        return True
                continue
            if signal == "execute:":
                # "execute:" in an object literal is a reachability signal,
                # but only if it's not in a comment
                for line in source.split("\n"):
                    stripped = line.strip()
                    if stripped.startswith("//"):
                        continue
                    if "execute:" in stripped or "execute :" in stripped:
                        return True
                continue
            # For other signals, the text match is sufficient
            return True
    return False


def _extract_calls(tree, lang) -> list[tuple[str, int, int]]:
    """Extract all call/new expressions with their qualified names.

    Uses tree-sitter queries to find call_expression nodes and AST walk
    for new_expression constructors (such as AWS SDK v3 `new *Command(...)`
    sinks), extracting their qualified name (e.g., stripe.refunds.create,
    execSync, GetSecretValueCommand).
    """
    from tree_sitter import Query, QueryCursor

    # Query for call expressions — both member_expression and identifier
    query = Query(lang, """
    (call_expression
      function: [(member_expression) @member
                 (identifier) @bare]
    ) @call
    """)

    cursor = QueryCursor(query)
    captures = cursor.captures(tree.root_node)

    calls: list[tuple[str, int, int]] = []

    # Process member expressions (e.g., stripe.refunds.create)
    for node in captures.get("member", []):
        qualified = _get_qualified_name(node)
        if qualified:
            calls.append((qualified, node.start_point[0] + 1, node.start_point[1]))

    # Process bare identifiers (e.g., execSync)
    for node in captures.get("bare", []):
        name = node.text.decode("utf-8")
        calls.append((name, node.start_point[0] + 1, node.start_point[1]))

    # Process constructor instantiations (e.g., new GetSecretValueCommand(...),
    # new DeleteObjectsCommand(...)), anchoring line/col at the new_expression.
    for node in _ts_walk(tree.root_node):
        if node.type != "new_expression":
            continue
        ctor = node.child_by_field_name("constructor")
        if ctor is None:
            continue
        if ctor.type == "identifier":
            calls.append((ctor.text.decode("utf-8"), node.start_point[0] + 1, node.start_point[1]))
        elif ctor.type == "member_expression":
            qualified = _get_qualified_name(ctor)
            if qualified:
                calls.append((qualified, node.start_point[0] + 1, node.start_point[1]))

    return calls


def _get_qualified_name(node) -> str:
    """Extract the qualified dotted name from a member_expression node."""
    parts: list[str] = []
    current = node

    while True:
        if hasattr(current, "children") and current.children:
            # Find the property identifier (rightmost)
            prop = None
            obj = None
            for child in current.children:
                if child.type == "property_identifier":
                    prop = child.text.decode("utf-8")
                elif child.type in ("member_expression", "identifier", "call_expression"):
                    obj = child

            if prop:
                parts.insert(0, prop)

            if obj and obj.type == "identifier":
                parts.insert(0, obj.text.decode("utf-8"))
                break
            elif obj and obj.type == "member_expression":
                current = obj
                continue
            elif obj and obj.type == "call_expression":
                # e.g., boto3.client("s3").deleteObjects()
                # Get the inner call's name
                for inner_child in obj.children:
                    if inner_child.type == "member_expression":
                        inner_name = _get_qualified_name(inner_child)
                        if inner_name:
                            parts.insert(0, inner_name)
                        break
                break
            else:
                break
        else:
            break

    return ".".join(parts) if parts else ""


def _matches_pattern(call_name: str, pattern: str) -> bool:
    """Check if a call name matches a pattern.

    Matches:
      - exact: "stripe.refunds.create" == "stripe.refunds.create"
      - suffix: "this.stripe.refunds.create" ends with "stripe.refunds.create"
      - bare: "execSync" == "execSync"
    """
    if call_name == pattern:
        return True
    if call_name.endswith("." + pattern):
        return True
    return False


# ---------------------------------------------------------------------------
# Guard soundness analysis (Work Order 1.5)
#
# Ported from go.py (_check_go_guard) and guards.py (check_guard).
# Replaces the v1 lexical-precedence heuristic that suppressed any finding
# whenever a guard name appeared on any earlier line in the file.
#
# The v2 algorithm checks three things:
#   1. DOMINANCE: the guard lies on every path to the sink (ancestor walk).
#      Defeated if inside: if-body the sink is not in, statically-false branch
#      (if false), nested function, or try/catch where the catch swallows.
#   2. BINDING: the guard's arguments share identifiers with the sink's.
#   3. RESULT USE: the guard's return value is consumed (assigned and tested,
#      used in a condition, returned, or thrown). Assert-style guards
#      (conventionally throw) are exempt from result-use.
#
# Returns 3-state (matching Python/Go parity):
#   ("guarded", msg)  → suppress
#   ("weak",     msg) → LOW, suffix -WEAK
#   ("unbound",  msg) → MEDIUM, suffix -UNBOUND
#   ("",         msg) → no guard found, keep original severity
#
# Bias: when uncertain whether a construct defeats a guard, treat it as
# defeated and flag it. A false positive is a review; a false negative is a
# clean report on code with a broken guard.
# ---------------------------------------------------------------------------


def _check_ts_guard(
    func_node,
    sink_call_node,
    root_node,
    source: bytes,
    guard_patterns: list[str],
) -> tuple[str, str]:
    """Check if a TS/JS sink is guarded by a dominating, parameter-bound guard.

    Ported from go.py._check_go_guard. See module docstring above for the
    full semantics.
    """
    sink_line = sink_call_node.start_point[0] + 1
    sink_start_byte = sink_call_node.start_byte

    # Find all guard-named calls in the function before the sink.
    # "Before" is by byte offset (execution order), not line number —
    # `if (guard()) { sink(); }` has guard and sink on the same line but
    # the guard's byte range precedes the sink's. A line-based check
    # would miss this common TS/JS pattern.
    guard_calls: list = []
    for node in _ts_walk(func_node):
        if node.type != "call_expression":
            continue
        if node.start_byte >= sink_start_byte:
            continue  # must be before the sink in byte order
        call_name = _ts_get_call_name(node, source)
        if not call_name:
            continue
        if _ts_matches_guard_name(call_name, guard_patterns):
            guard_calls.append((node, call_name))

    if not guard_calls:
        return ("", "")

    # Check dominance for each guard call
    for guard_call, guard_name in guard_calls:
        if not _ts_dominates(guard_call, sink_line, func_node, source):
            continue

        # Check if the guard is assert-style (conventionally throws)
        is_assert_style = _ts_is_assert_style(guard_name, root_node, source)

        # Check parameter binding
        is_bound = _ts_is_bound(guard_call, sink_call_node, source)

        # Check result use
        result_used = _ts_is_result_used(guard_call, func_node, source)

        if is_assert_style:
            # Assert-style guards conventionally throw on failure.
            # Binding is NOT required — the guard raises regardless.
            # But if the result is explicitly discarded (_ = / void), it's WEAK.
            if _ts_is_explicitly_discarded(guard_call, source):
                return ("weak", "assert-style guard dominates but its return value is discarded")
            return ("guarded", "assert-style guard dominates and conventionally throws on failure")
        else:
            # Non-assert-style: may return bool. Binding AND result use required.
            if is_bound and result_used:
                return ("guarded", "guard dominates, is parameter-bound, and result is used")
            elif is_bound and not result_used:
                return ("weak", "a guard call dominates and is bound, but its return value is discarded")
            elif not is_bound and result_used:
                return ("unbound", "a guard call dominates and its result is used, but it shares no parameters with the sink's arguments")
            else:
                return ("unbound", "a guard call dominates but shares no parameters with the sink's arguments and its result is discarded")

    # Guard exists but does not dominate — treat as no guard
    return ("", "")


def _ts_walk(node):
    """Generator: yield all descendants of a tree-sitter node (including itself)."""
    yield node
    for child in node.children:
        yield from _ts_walk(child)


def _ts_get_call_name(call_node, source: bytes) -> str:
    """Extract the qualified name from a TS call_expression or new_expression node.

    Handles: bare identifier (execSync, GetSecretValueCommand), member expression
    (fs.rmSync), and deeper member expressions (stripe.refunds.create).
    """
    func = call_node.child_by_field_name("function") or call_node.child_by_field_name("constructor")
    if func is None:
        return ""
    return _ts_node_text(func, source)


def _ts_node_text(node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _ts_matches_guard_name(call_name: str, guard_patterns: list[str]) -> bool:
    """Check if a TS call name matches any guard pattern.

    Handles both camelCase (TS convention) and snake_case. Mirrors
    go.py._matches_guard_name.
    """
    name_lower = call_name.lower()
    last_segment = name_lower.rsplit(".", 1)[-1]
    # Normalize: remove underscores so checkPermission matches check_permission
    name_normalized = last_segment.replace("_", "")
    for pattern in guard_patterns:
        p = pattern.lower()
        if p == name_lower or p == last_segment:
            return True
        if name_lower.endswith("." + p):
            return True
        # camelCase match
        p_normalized = p.replace("_", "")
        if p_normalized == name_normalized:
            return True
    # Validation-guard name patterns (check_*, verify_*, etc.) — same set as
    # guards.py._is_validation_guard_name.
    stripped = last_segment.lstrip("_")
    validation_prefixes = (
        "check", "verify", "validate", "ensure", "require", "enforce",
        "assert", "authorize", "authenticate", "guard", "gate", "permit",
        "allow", "deny", "can", "may", "must",
    )
    for prefix in validation_prefixes:
        if stripped.startswith(prefix):
            return True
        # camelCase variant: checkPermission starts with "check"
        if name_normalized.startswith(prefix.replace("_", "")):
            return True
    return False


def _ts_is_assert_style(call_name: str, root_node, source: bytes) -> bool:
    """Check if a TS guard call name is assert-style (conventionally throws).

    Work Order 1.5: unlike the v1 substring heuristic, this function first
    tries LOCAL RESOLUTION — finding the function definition in the same
    file and checking whether it contains a `throw` statement. If found,
    the guard is assert-style. This correctly classifies user-defined
    guards like `authorizeBool` (returns boolean, no throw) as boolean-style,
    which the substring heuristic missed.

    If the function cannot be resolved locally (imported), falls back to a
    name-based heuristic with prefix and exact-name sets mirroring
    guards.py._resolve_guard_style.
    """
    # 1. Local resolution: find the function definition in the same file.
    local_def = _ts_find_function_def(root_node, call_name, source)
    if local_def is not None:
        return _ts_function_throws(local_def, source)

    # 2. Unresolvable: fall back to name heuristic.
    name_lower = call_name.lower().split(".")[-1]
    name_normalized = name_lower.replace("_", "")

    # Prefixes that conventionally throw
    assert_prefixes = ("assert", "require", "enforce", "must", "ensure")
    for prefix in assert_prefixes:
        if name_lower.startswith(prefix + "_") or name_lower == prefix:
            return True
        # camelCase: assertFoo starts with "assert" followed by uppercase
        if name_normalized.startswith(prefix) and len(name_normalized) > len(prefix):
            orig_after = name_lower[len(prefix):len(prefix)+1]
            if orig_after.isupper() or orig_after == "_":
                return True

    # Exact names that conventionally throw or block (snake_case + camelCase)
    conventional_assert = {
        "assert", "require", "enforce", "ensure", "must",
        "authorize", "authenticate", "authorize_request", "authorize_action",
        "verify", "validate", "guard", "gate", "policy_gate", "policy_check",
        "guard_action", "guard_request",
        "enforce_policy", "enforce_permission", "enforce_authorization",
        "assert_can", "assert_allowed", "assert_authorized", "assert_permitted",
        "can_user", "user_can", "user_may",
        "audit_and_allow", "audit_and_execute", "audit_and_proceed",
        "verify_pccb", "verify_proof", "verify_token", "verify_signature",
        "elicit", "elicitation", "request_elicitation",
        "confirm", "confirm_action", "confirm_proceed",
        "human_approval", "human_in_the_loop", "human_confirmation",
        "casbin_enforce",
        "jwt_required", "require_jwt",
        "require_auth", "require_authentication", "require_authorization",
        "login_required", "requires_login", "requires_auth",
        "require_admin", "requires_admin", "admin_required",
        "require_superuser",
        "auth_required", "authz_required", "require_authz",
        "verify_mtls", "require_client_cert", "require_api_key",
    }
    if name_lower in conventional_assert:
        return True
    # camelCase exact match
    for entry in conventional_assert:
        if entry.replace("_", "") == name_normalized:
            return True

    # NOTE: deliberately NO substring match here. The Go detector's substring
    # match (entry in name_lower) caused "authorize" to match "authorizebool",
    # misclassifying boolean guards as assert-style. Local resolution is the
    # principled fix; the name heuristic is a narrow fallback for unresolvable
    # (imported) guards only.
    return False


def _ts_find_function_def(root_node, name: str, source: bytes):
    """Find a function_declaration or method_definition by name in the AST.

    Handles dotted names (obj.authorize -> authorize). Returns the node or None.
    """
    short_name = name.split(".")[-1]
    for node in _ts_walk(root_node):
        if node.type in ("function_declaration", "method_definition", "function_expression"):
            for child in node.children:
                if child.type in ("identifier", "property_identifier"):
                    child_text = _ts_node_text(child, source)
                    if child_text == short_name or child_text == name:
                        return node
    return None


def _resolve_child_process_imports(root_node, source: bytes) -> set[str]:
    """Resolve which identifier names are bound to child_process imports.

    Work Order 1.8: used to verify that a bare `exec(cmd)` or `spawn(cmd)`
    call is genuine shell execution (imported from "child_process") rather
    than a user-defined function or unrelated global.

    Handles all common import forms:
      - `import { exec } from "child_process"`       -> {"exec"}
      - `import { exec as runCommand } from "..."`   -> {"runCommand"}
      - `import { exec, spawn } from "child_process"` -> {"exec", "spawn"}
      - `import * as cp from "child_process"`         -> {"cp"}
      - `import child_process from "child_process"`   -> {"child_process"}
      - `const cp = require("child_process")`         -> {"cp"}

    Returns a set of identifier names that, when used as a bare call or as
    a member-expression receiver, indicate child_process access.
    """
    bindings: set[str] = set()
    for node in _ts_walk(root_node):
        if node.type == "import_statement":
            # Check if the source is "child_process"
            source_text = ""
            for child in node.children:
                if child.type == "string":
                    source_text = _ts_node_text(child, source).strip().strip('"').strip("'")
                    break
            if source_text not in ("child_process", "node:child_process"):
                continue
            # Extract the import clause
            clause = node.child_by_field_name("source")
            # Walk the import_clause to find imported names
            for child in node.children:
                if child.type == "import_clause":
                    # Named imports: { exec }, { exec as runCommand }, { exec, spawn }
                    for sub in _ts_walk(child):
                        if sub.type == "import_specifier":
                            # import_specifier has: identifier (imported) and optionally identifier (local)
                            idents = [c for c in sub.children if c.type == "identifier"]
                            if len(idents) == 1:
                                bindings.add(_ts_node_text(idents[0], source))
                            elif len(idents) >= 2:
                                # The local alias is the second identifier
                                bindings.add(_ts_node_text(idents[1], source))
                        elif sub.type == "namespace_import":
                            # import * as cp
                            for c in sub.children:
                                if c.type == "identifier":
                                    bindings.add(_ts_node_text(c, source))
                        elif sub.type == "identifier" and child.type == "import_clause":
                            # import child_process from "child_process" (default import)
                            # The identifier is a direct child of import_clause
                            if sub.parent == child:
                                bindings.add(_ts_node_text(sub, source))
        elif node.type == "lexical_declaration" or node.type == "variable_declaration":
            # const cp = require("child_process")
            for decl in node.children:
                if decl.type == "variable_declarator":
                    value = decl.child_by_field_name("value")
                    if value is None or value.type != "call_expression":
                        continue
                    func = value.child_by_field_name("function")
                    if func is None or _ts_node_text(func, source) != "require":
                        continue
                    args = value.child_by_field_name("arguments")
                    if args is None:
                        continue
                    for arg in args.children:
                        if arg.type == "string":
                            arg_text = _ts_node_text(arg, source).strip().strip('"').strip("'")
                            if arg_text in ("child_process", "node:child_process"):
                                name_node = decl.child_by_field_name("name")
                                if name_node and name_node.type == "identifier":
                                    bindings.add(_ts_node_text(name_node, source))
    return bindings


# Node's filesystem module, under every specifier it is published as, mapped to
# the dotted prefix TS_SINK_RULES patterns are written in ("fs.writeFileSync",
# "fs.promises.writeFile").
_FS_MODULE_PREFIXES: dict[str, str] = {
    "fs": "fs",
    "node:fs": "fs",
    "fs/promises": "fs.promises",
    "node:fs/promises": "fs.promises",
}


def _ts_string_value(node) -> str | None:
    """The value of a plain string literal node, or None for anything else."""
    if node is None or node.type != "string":
        return None
    return "".join(
        c.text.decode("utf-8") for c in node.children if c.type == "string_fragment"
    )


def _require_module(node) -> str | None:
    """Module specifier of a ``require("<module>")`` call node, else None."""
    if node is None or node.type != "call_expression":
        return None
    func = node.child_by_field_name("function")
    if func is None or func.type != "identifier" or func.text != b"require":
        return None
    args = node.child_by_field_name("arguments")
    strings = [c for c in args.named_children] if args is not None else []
    if len(strings) != 1:
        return None
    return _ts_string_value(strings[0])


def _resolve_fs_bindings(root_node) -> dict[str, str]:
    """Map local identifiers bound to Node's fs module onto their dotted name.

    The FILE-WRITE and DATA-DELETE-FILE patterns are written as
    ``fs.writeFileSync`` / ``fs.promises.rm``, which only matches code that
    calls through a binding literally named ``fs``. Modern Node code mostly
    imports the functions themselves:

      import { writeFileSync } from "node:fs"    writeFileSync -> fs.writeFileSync
      import { rm as remove } from "fs/promises"  remove        -> fs.promises.rm
      import { promises as fsp } from "fs"         fsp           -> fs.promises
      import fsp from "node:fs/promises"           fsp           -> fs.promises
      import * as nodefs from "fs"                 nodefs        -> fs
      const { unlinkSync: u } = require("fs")      u             -> fs.unlinkSync
      const fsp = require("fs").promises           fsp           -> fs.promises

    Resolution is anchored on the import, never on the name: a local function
    that happens to be called ``writeFileSync`` is not an fs call and is not
    mapped. Shadowing of an imported binding inside a nested scope is not
    tracked (it is not tracked for child_process bindings either).
    """
    bindings: dict[str, str] = {}
    for node in _ts_walk(root_node):
        if node.type == "import_statement":
            prefix = _FS_MODULE_PREFIXES.get(
                _ts_string_value(node.child_by_field_name("source")) or ""
            )
            if prefix is None:
                continue
            for clause in node.children:
                if clause.type != "import_clause":
                    continue
                for part in clause.named_children:
                    if part.type == "identifier":            # default import
                        bindings[part.text.decode("utf-8")] = prefix
                    elif part.type == "namespace_import":    # * as X
                        for c in part.named_children:
                            if c.type == "identifier":
                                bindings[c.text.decode("utf-8")] = prefix
                    elif part.type == "named_imports":       # { a, b as c }
                        for spec in part.named_children:
                            if spec.type != "import_specifier":
                                continue
                            name = spec.child_by_field_name("name")
                            alias = spec.child_by_field_name("alias") or name
                            if name is not None and alias is not None:
                                bindings[alias.text.decode("utf-8")] = (
                                    f"{prefix}.{name.text.decode('utf-8')}"
                                )
        elif node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            target = node.child_by_field_name("name")
            if value is None or target is None:
                continue
            suffix = ""
            if value.type == "member_expression":            # require("fs").promises
                prop = value.child_by_field_name("property")
                if prop is None:
                    continue
                suffix = "." + prop.text.decode("utf-8")
                value = value.child_by_field_name("object")
            prefix = _FS_MODULE_PREFIXES.get(_require_module(value) or "")
            if prefix is None:
                continue
            prefix += suffix
            if target.type == "identifier":
                bindings[target.text.decode("utf-8")] = prefix
            elif target.type == "object_pattern":
                for prop in target.named_children:
                    if prop.type == "shorthand_property_identifier_pattern":
                        n = prop.text.decode("utf-8")
                        bindings[n] = f"{prefix}.{n}"
                    elif prop.type == "pair_pattern":
                        key = prop.child_by_field_name("key")
                        val = prop.child_by_field_name("value")
                        if key is not None and val is not None and val.type == "identifier":
                            bindings[val.text.decode("utf-8")] = (
                                f"{prefix}.{key.text.decode('utf-8')}"
                            )
    return bindings


def _ts_canonical_fs_name(call_name: str, fs_bindings: dict[str, str]) -> str | None:
    """``call_name`` rewritten through an fs import binding, or None.

    ``writeFileSync`` -> ``fs.writeFileSync`` and ``fsp.rm`` -> ``fs.promises.rm``
    when those identifiers are bound to Node's fs module in this file.
    """
    if not fs_bindings:
        return None
    head, dot, rest = call_name.partition(".")
    prefix = fs_bindings.get(head)
    if prefix is None:
        return None
    return f"{prefix}.{rest}" if dot else prefix


def _ts_function_throws(func_node, source: bytes) -> bool:
    """Check if a TS function contains a throw statement.

    A function that throws is assert-style — the guard enforces by throwing.
    A function that only returns is boolean-style.
    """
    for node in _ts_walk(func_node):
        if node.type == "throw_statement":
            return True
    return False


def _ts_dominates(guard_call, sink_line: int, func_node, source: bytes) -> bool:
    """Check if a TS guard call dominates the sink (lies on every path to it).

    A guard does NOT dominate if it is:
      - inside an `if` body the sink is not also inside
      - inside a statically-false branch (`if (false)`, `if (0)`, `if (null)`)
      - inside a nested function/arrow_function
      - inside a try block whose catch clause swallows exceptions
        (catches a broad type and has an empty body or only `pass`-like
        statements with no re-throw)
    """
    for node in _ts_walk(func_node):
        if node.type == "if_statement":
            condition = node.child_by_field_name("condition")
            consequence = node.child_by_field_name("consequence")
            alternative = node.child_by_field_name("alternative")

            # Statically-false condition
            if condition is not None:
                cond_text = _ts_node_text(condition, source).strip()
                if cond_text in ("false", "0", "null", "undefined", "void 0"):
                    if _ts_node_contains(guard_call, consequence) or _ts_node_contains(guard_call, alternative):
                        return False

            # Guard in consequence but sink not in consequence
            if consequence and _ts_node_contains(guard_call, consequence):
                if not _ts_node_contains_line(consequence, sink_line):
                    return False
            # Guard in alternative but sink not in alternative
            if alternative and _ts_node_contains(guard_call, alternative):
                if not _ts_node_contains_line(alternative, sink_line):
                    return False

        elif node.type == "try_statement":
            # If guard is inside the try body, check whether any catch
            # clause swallows exceptions (defeats an assert-style guard).
            try_body = node.child_by_field_name("body")
            if try_body and _ts_node_contains(guard_call, try_body):
                # Check each catch_clause — if ANY catch swallows, the
                # guard's throw is defeated.
                for child in node.children:
                    if child.type == "catch_clause":
                        if _ts_catch_swallows(child, source):
                            return False

        elif node.type in ("function_declaration", "method_definition",
                           "function_expression", "arrow_function"):
            # Guard inside a nested function — does not dominate
            if _ts_node_contains(guard_call, node) and node is not func_node:
                # But the sink might also be inside this nested function.
                # If so, the guard can still dominate (lexical scope).
                if not _ts_node_contains_line(node, sink_line):
                    return False

    return True


def _ts_catch_swallows(catch_node, source: bytes) -> bool:
    """Check if a catch clause swallows exceptions (no re-throw, empty or pass-only body).

    A catch that catches a broad type (Exception, Error, any, or untyped)
    and has an empty body, a body with only comments, or a body that does
    not re-throw, defeats an assert-style guard's throw.

    Conservative: if the catch has a type guard (e.g., catch (e if e.code === 'X')),
    or if the body contains a throw, it does NOT swallow.
    """
    body = catch_node.child_by_field_name("body")
    if body is None:
        return True  # no body — definitely swallows

    # Walk the body looking for a throw statement
    for node in _ts_walk(body):
        if node.type == "throw_statement" and node is not body:
            return False  # re-throws — does not swallow

    # No throw in the body. Check if the body is effectively empty
    # (only contains the block node and maybe comments/empty statements).
    has_real_statement = False
    for child in body.children:
        if child.type in ("comment", "block"):
            continue
        if child.type == "empty_statement":
            continue
        # An expression_statement with just an identifier or literal is
        # effectively a no-op (e.g., `catch (e) { undefined; }`)
        if child.type == "expression_statement":
            text = _ts_node_text(child, source).strip().rstrip(";").strip()
            if text in ("", "undefined", "null", "void 0", "0", "false", "true"):
                continue
            # A call like console.log(e) is a real statement but still swallows
            has_real_statement = True
            continue
        has_real_statement = True

    # If the body has real statements but no throw, it swallows.
    # If the body is empty, it definitely swallows.
    return True


def _ts_node_contains(inner, outer) -> bool:
    """Check if the outer node contains the inner node (by byte range)."""
    if outer is None:
        return False
    return (inner.start_byte >= outer.start_byte and
            inner.end_byte <= outer.end_byte)


def _ts_node_contains_line(node, line: int) -> bool:
    """Check if a line number is within a node's line range."""
    if node is None:
        return False
    start_line = node.start_point[0] + 1
    end_line = node.end_point[0] + 1
    return start_line <= line <= end_line


def _ts_is_bound(guard_call, sink_call, source: bytes) -> bool:
    """Check if the guard's arguments share identifiers with the sink's.

    Ported from go.py._go_is_bound. Resolves one level of simple aliasing.
    """
    guard_args = _ts_collect_arg_names(guard_call, source)
    sink_args = _ts_collect_arg_names(sink_call, source)

    if not guard_args or not sink_args:
        # If either has no named args, we can't determine binding — be
        # conservative and say it IS bound (avoids false UNBOUND).
        return True

    shared = guard_args & sink_args
    return bool(shared)


def _ts_collect_arg_names(call_node, source: bytes) -> set[str]:
    """Collect identifier names from a TS call's arguments."""
    names: set[str] = set()
    args = call_node.child_by_field_name("arguments")
    if args is None:
        return names
    for child in args.children:
        if child is None:
            continue
        if child.type == "identifier":
            names.add(_ts_node_text(child, source))
        elif child.type == "member_expression":
            # obj.field — take the base identifier
            obj = child.child_by_field_name("object")
            if obj and obj.type == "identifier":
                names.add(_ts_node_text(obj, source))
    return names


def _ts_is_result_used(guard_call, func_node, source: bytes) -> bool:
    """Check if the TS guard call's return value is used.

    A guard call is "result used" if:
      - It's in an if/while/for condition: `if (guard(...)) { ... }`
      - It's in a variable declaration with subsequent test:
        `const ok = guard(...); if (ok) { ... }`
      - It's in a return statement: `return guard(...)`
      - It's in a throw statement: `throw guard(...)`
      - It's in a binary expression: `guard(...) && ...`, `!guard(...)`

    A standalone expression statement is "result NOT used".
    """
    guard_start = guard_call.start_byte
    guard_end = guard_call.end_byte

    for node in _ts_walk(func_node):
        if not (node.start_byte <= guard_start and guard_end <= node.end_byte):
            continue
        if node is guard_call:
            continue

        # if (guard(...)) { ... }
        if node.type == "if_statement":
            condition = node.child_by_field_name("condition")
            if condition and _ts_node_contains(guard_call, condition):
                return True
        # while / for / do-while condition
        if node.type in ("while_statement", "for_statement", "do_statement"):
            cond = node.child_by_field_name("condition")
            if cond and _ts_node_contains(guard_call, cond):
                return True
        # const ok = guard(...) — lexical/variable declaration
        if node.type in ("lexical_declaration", "variable_declaration"):
            # Check if guard_call is in the initializer
            for child in node.children:
                if child.type == "variable_declarator":
                    value = child.child_by_field_name("value")
                    if value and _ts_node_contains(guard_call, value):
                        # Found: const X = guard(...). Check if X is
                        # subsequently tested in an if/return.
                        name_node = child.child_by_field_name("name")
                        if name_node and name_node.type == "identifier":
                            var_name = _ts_node_text(name_node, source)
                            if _ts_var_subsequently_tested(var_name, func_node, guard_call, source):
                                return True
                        return False  # assigned but not tested → not used
        # assignment: ok = guard(...)
        if node.type == "assignment_expression":
            right = node.child_by_field_name("right")
            if right and _ts_node_contains(guard_call, right):
                left = node.child_by_field_name("left")
                if left and left.type == "identifier":
                    var_name = _ts_node_text(left, source)
                    if _ts_var_subsequently_tested(var_name, func_node, guard_call, source):
                        return True
                return False
        # return guard(...)
        if node.type == "return_statement":
            if _ts_node_contains(guard_call, node):
                return True
        # throw guard(...)
        if node.type == "throw_statement":
            if _ts_node_contains(guard_call, node):
                return True
        # binary/unary expression: guard(...) && ..., !guard(...)
        if node.type in ("binary_expression", "unary_expression"):
            # If the guard call is a direct operand, its result is used.
            if _ts_node_contains(guard_call, node):
                return True

    # Standalone expression statement — result is NOT used
    return False


def _ts_var_subsequently_tested(var_name: str, func_node, guard_call, source: bytes) -> bool:
    """Check if a variable name is tested in an if/while/return after the guard call."""
    guard_line = guard_call.start_point[0] + 1
    for node in _ts_walk(func_node):
        if node.type in ("if_statement", "while_statement", "for_statement", "do_statement"):
            cond = node.child_by_field_name("condition")
            if cond is None:
                continue
            if node.start_point[0] + 1 < guard_line:
                continue  # must be after the guard
            cond_text = _ts_node_text(cond, source)
            if var_name in cond_text:
                return True
        if node.type == "return_statement":
            if node.start_point[0] + 1 < guard_line:
                continue
            ret_text = _ts_node_text(node, source)
            if var_name in ret_text:
                return True
    return False


def _ts_is_explicitly_discarded(guard_call, source: bytes) -> bool:
    """Check if the guard call's return value is explicitly discarded.

    In TS/JS, there's no `_` discard like Go. But `void guard(...)` explicitly
    discards. A standalone expression statement also discards, but that's
    already handled by _ts_is_result_used returning False.
    """
    parent = guard_call.parent
    if parent is None:
        return False
    # void guard(...)
    if parent.type == "unary_expression":
        operator = parent.child_by_field_name("operator")
        if operator is not None:
            op_text = _ts_node_text(operator, source)
            if op_text == "void":
                return True
    return False


def _find_call_at_line(tree, line: int, source: bytes = b"", call_name: str = ""):
    """Find the call_expression or new_expression node at the given line.

    Used by analyze_typescript_file to get the sink_call_node for binding
    analysis. If ``call_name`` and ``source`` are provided, returns the
    first call whose qualified name matches — this disambiguates same-line
    calls where a guard and sink share a line (e.g.,
    `if (guard()) { sink(); }`).

    Without name filtering, returns the smallest call_expression spanning
    the line (preferring calls that START on the line).
    """
    best_match = None
    for node in _ts_walk(tree.root_node):
        if node.type not in ("call_expression", "new_expression"):
            continue
        start = node.start_point[0] + 1
        end = node.end_point[0] + 1
        if not (start <= line <= end):
            continue
        # If a call_name is specified, only accept calls matching it.
        if call_name and source:
            node_name = _ts_get_call_name(node, source)
            if node_name != call_name:
                continue
        # Prefer the call that STARTS on this line (the sink), over one
        # that merely spans it.
        if start == line:
            return node
        if best_match is None or (node.end_byte - node.start_byte) < (best_match.end_byte - best_match.start_byte):
            best_match = node
    return best_match


def _find_dominating_ts_guard_name(
    func_node,
    sink_call_node,
    source: bytes,
    guard_patterns: list[str],
) -> str:
    """Return the first dominating guard call name before ``sink_call_node``."""
    sink_line = sink_call_node.start_point[0] + 1
    sink_start_byte = sink_call_node.start_byte
    for node in _ts_walk(func_node):
        if node.type != "call_expression" or node.start_byte >= sink_start_byte:
            continue
        cname = _ts_get_call_name(node, source)
        if cname and _ts_matches_guard_name(cname, guard_patterns):
            if _ts_dominates(node, sink_line, func_node, source):
                return cname
    return ""


__all__ = [
    "TSFinding",
    "analyze_typescript_file",
    "is_typescript_extra_available",
    "TS_SINK_RULES",
    "TS_REACHABILITY_SIGNALS",
    "TS_GUARD_PATTERNS",
    "discover_all_ts_sinks",
]


# ---------------------------------------------------------------------------
# Sink discovery (cross-file reachability layer)
# ---------------------------------------------------------------------------


def discover_all_ts_sinks(
    filepath: str | Path,
    guard_patterns: list[str] | None = None,
) -> list[dict]:
    """Discover ALL sink matches in a TS/JS file, regardless of reachability.

    This function is used by the cross-file reachability layer
    (``actenon_scan.repository.cross_language_reach``) to find sinks in
    functions that the per-file scan skipped because the enclosing
    function wasn't directly recognised as a tool handler. The
    cross-file layer then promotes these sinks to transitively-reachable
    findings when it can prove the enclosing function is reachable from
    a registered model handler.

    Returns a list of dicts, each with keys:
      - ``file`` (str)
      - ``line`` (int)
      - ``col`` (int)
      - ``rule_id`` (str)
      - ``category`` (str)
      - ``severity`` (str)
      - ``description`` (str)
      - ``call_text`` (str — short text of the call expression)
      - ``guard_status`` (str — ``"guarded"``, ``"weak"``, ``"unbound"``, or ``""``)
      - ``guard_message`` (str)
      - ``guard_name`` (str — dominating callee guard name if any)
    """
    if not is_typescript_extra_available():
        return []

    from tree_sitter import Language, Parser
    import tree_sitter_typescript as tsts

    filepath = Path(filepath)
    suffix = filepath.suffix.lower()
    if suffix == ".tsx":
        lang = Language(tsts.language_tsx())
    elif suffix in (".ts", ".mts", ".cts"):
        lang = Language(tsts.language_typescript())
    elif suffix in (".js", ".jsx", ".mjs", ".cjs"):
        lang = Language(tsts.language_tsx() if suffix == ".jsx" else tsts.language_typescript())
    else:
        return []

    try:
        source = filepath.read_text(encoding="utf-8-sig")
    except (UnicodeDecodeError, OSError):
        return []
    source_bytes = source.encode("utf-8")
    parser = Parser(lang)
    tree = parser.parse(source_bytes)

    effective_guards = list(guard_patterns) if guard_patterns else []
    for g in TS_GUARD_PATTERNS:
        if g not in effective_guards:
            effective_guards.append(g)

    calls = _extract_calls(tree, lang)

    # Build a map from (call_name, line, col) → call_expression/new_expression node
    # for call_text and guard binding extraction.
    call_nodes_by_pos: dict[tuple[str, int, int], object] = {}
    for node in _ts_walk(tree.root_node):
        if node.type not in ("call_expression", "new_expression"):
            continue
        func = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        if func is None:
            continue
        call_name = _ts_node_text(func, source_bytes)
        if not call_name:
            continue
        call_nodes_by_pos[(call_name, node.start_point[0] + 1, node.start_point[1])] = node

    # Re-resolve imports for bare-only pattern matching (exec/spawn/execFile
    # from child_process). The bare_only logic in analyze_typescript_file
    # checks child_process_bindings; we replicate the same here.
    child_process_bindings = _resolve_child_process_imports(tree.root_node, source_bytes)
    fs_bindings = _resolve_fs_bindings(tree.root_node)

    results: list[dict] = []
    for call_name, line, col in calls:
        # Find the call node for this position.
        call_node = call_nodes_by_pos.get((call_name, line, col))
        is_member_expr = False
        actual_receiver = ""
        if call_node is not None:
            func_node_at_pos = call_node.child_by_field_name("function") or call_node.child_by_field_name("constructor")
            if func_node_at_pos is not None and func_node_at_pos.type == "member_expression":
                is_member_expr = True
                obj = func_node_at_pos.child_by_field_name("object")
                if obj is not None:
                    actual_receiver = _ts_node_text(obj, source_bytes)
        fs_name = _ts_canonical_fs_name(call_name, fs_bindings)

        for rule in TS_SINK_RULES:
            bare_only = set(rule.get("bare_only_patterns", []))
            global_receivers = set(rule.get("global_receivers", []))
            matched = False
            for pattern in rule["patterns"]:
                if pattern in bare_only:
                    if call_name == pattern and not is_member_expr:
                        matched = True
                        break
                    if is_member_expr and call_name == pattern:
                        if actual_receiver in global_receivers:
                            matched = True
                            break
                        if actual_receiver in child_process_bindings and pattern in ("exec", "spawn", "execFile"):
                            matched = True
                            break
                        continue
                    if is_member_expr and call_name != pattern:
                        last_seg = call_name.rsplit(".", 1)[-1]
                        if last_seg == pattern:
                            if actual_receiver in global_receivers:
                                matched = True
                                break
                            if actual_receiver in child_process_bindings and pattern in ("exec", "spawn", "execFile"):
                                matched = True
                                break
                            if "." in call_name and call_name.startswith(tuple(global_receivers)):
                                receiver_from_name = call_name.rsplit(".", 1)[0]
                                if receiver_from_name in global_receivers or receiver_from_name in child_process_bindings:
                                    matched = True
                                    break
                            continue
                        continue
                    continue
                if _matches_pattern(call_name, pattern) or (
                    fs_name is not None and _matches_pattern(fs_name, pattern)
                ):
                    matched = True
                    break
            if matched:
                call_text = ""
                if call_node is not None:
                    call_text = _ts_node_text(call_node, source_bytes)
                guard_status = ""
                guard_message = ""
                guard_name = ""
                enclosing_func = _find_enclosing_ts_function(tree, line)
                if (
                    rule["id"].startswith("DATA-DELETE")
                    and enclosing_func is not None
                    and call_node is not None
                    and _ts_deletes_own_temp(call_node, enclosing_func, source_bytes)
                ):
                    break  # removes a temp file this same function created: no sink
                if enclosing_func is not None and call_node is not None:
                    guard_status, guard_message = _check_ts_guard(
                        enclosing_func,
                        call_node,
                        tree.root_node,
                        source_bytes,
                        effective_guards,
                    )
                    if guard_status:
                        guard_name = _find_dominating_ts_guard_name(
                            enclosing_func, call_node, source_bytes, effective_guards
                        )
                results.append({
                    "file": str(filepath),
                    "line": line,
                    "col": col,
                    "rule_id": rule["id"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "call_text": call_text,
                    "guard_status": guard_status,
                    "guard_message": guard_message,
                    "guard_name": guard_name,
                })
                break  # one finding per call
    return results

