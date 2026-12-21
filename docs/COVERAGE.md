# Coverage — what scan verifies, and what it structurally cannot

Scan is a static analyser. This document states precisely where its guarantees
end. It exists because the most valuable thing a security tool can publish is
the boundary of its own competence: a scanner that implies more coverage than
it has converts a real risk into a false sense of safety, which is worse than
no scanner at all.

Everything below is pinned by tests. The benchmark
(`python scripts/benchmark.py`) reports three numbers, and the cases behind
them live in `tests/benchmark/{recall,precision,soundness}/`.

---

---

## The coverage contract

Each agent architecture is a row. **A row may claim COVERED only when a
hand-triaged true positive exists on a pinned commit of a real repository**,
recorded in [`tests/benchmark/corpus-evidence.json`](../tests/benchmark/corpus-evidence.json).
A synthetic fixture is not sufficient: it proves the detector fires on code we
wrote, which is not evidence that it fires on code anyone else wrote.

`scripts/check_coverage_contract.py` enforces this table in CI. It fails if a
row claims COVERED without matching triaged evidence, if a non-COVERED row
cites evidence, if the COVERED count disagrees with `baseline.recall_corpus`,
or if a recall fixture has no row here.

| ID | Architecture | Status | Corpus evidence |
|---|---|---|---|
| `r01` | MCP tool decorator — `@mcp.tool` | COVERED | `r01_mcp_tool` |
| `r02` | MCP request handler — TS `setRequestHandler` | COVERED | `r02_langchain_tool` |
| `r03` | Tool base class — `BaseTool` subclass `_run`/`_execute` | COVERED | `r03_basetool` |
| `r04` | Function-tool decorator — `@function_tool` | PARTIAL | - |
| `r05` | Custom agent loop — LLM output flows to a sink | NOT COVERED | - |
| `r06` | Action/observation dispatcher — `run_action` | NOT COVERED | - |
| `r07` | Raw tool-schema dispatch — switch on tool name | PARTIAL | - |
| `r08` | SMTP `send_message` — `smtplib.SMTP(...).send_message(...)` | PARTIAL | - |
| `r09` | Shell execution without external_execution guard | PARTIAL | - |
| `r10` | SQL execute without validation guard | PARTIAL | - |
| `r11` | Same-class method resolution — `BaseTool._run` → `self.helper()` → sink. Phase 5 also resolves the nested-`@tool` shape: `__init__` defines `@tool def file_tool(): self._handle_delete(...)`, where `_handle_delete` is a same-class method with the sink (langchain `anthropic_tools.py:1040`, `file_search.py:314`). | PARTIAL | - |
| `r12` | Same-class multi-hop (≤3 hops) — `BaseTool._execute` → `self.a()` → `self.b()` → sink. Phase 5 also follows the MCP callback-registration + executor shape: `@server.call_tool()` handler invokes `asyncio.to_thread(self._execute, …)` which calls `self._ensure_namespace()` which calls `exec(...)` (browser-use `cli_mcp.py:105`, 3 hops; `:128`, 1 hop). | PARTIAL | - |
| `r13` | Same-class multi-hop (2 hops, email) — `BaseTool._execute` → `self.send()` → `smtp.send_message` | PARTIAL | - |
| `r15` | MCP callback registration — `@server.call_tool()` nested handler invokes a same-class method via `asyncio.to_thread(self.M)`. Resolved by suffix-matching on `tool_decorators` (Phase 5) plus the `callback_executor_functions` whitelist. | PARTIAL | - |
| `r16` | List-assigned-once tool registration — Toolkit `__init__` builds `tools = [self.M, …]` (literal, single assignment, no `.append()`) and passes it to `super().__init__(tools=tools)`. Resolved by extending `_is_in_tool_list` to handle `self.M` references and the local-list-then-pass shape (Phase 5.2). Conditional `tools.append(self.M)` (agno/agentql.py, agno/telegram.py) is dynamic registration and is NOT resolved — disclosed as an unresolved entry point. | PARTIAL | - |
| `r17` | Nested-`@tool` helper call — `__init__` defines `@tool def file_tool(): self.helper()` where `helper` is a same-class method with the sink. Resolved by recognising nested agent-reachable FunctionDefs as same-class-reachable entrypoints (Phase 5.1). | PARTIAL | - |

**COVERED (3)** — detector fires, and it has been shown to fire on real code
that a third party wrote.

**PARTIAL (2)** — the detector exists and fires on its synthetic fixture, but
no corpus true positive has been produced yet. `r04` fires on
`r04_openai_function_tool.py`; the only corpus candidate found so far
(openai-agents `streamablehttp_example/main.py:91`) was triaged a **false**
positive and fixed by the `__main__` exclusion, so the architecture stays
PARTIAL rather than being credited. `r07` produces zero candidates across
21,308 corpus files at zero precision cost.

**NOT COVERED (2)** — recorded negative results, detail below. These are
listed rather than omitted because a missing row reads as "not applicable"
when the truth is "tried, and it did not work".

### Minimal examples

```python
# r01 — COVERED
@mcp.tool()
def run(cmd: str):
    subprocess.run(cmd, shell=True)      # flagged

# r03 — COVERED
class DeleteFileTool(BaseTool):
    def _execute(self, path: str):
        os.remove(path)                  # flagged

# r04 — PARTIAL (fires on fixture, no corpus TP yet)
@function_tool
def run(cmd: str):
    subprocess.run(cmd, shell=True)      # flagged

# r05 — NOT COVERED: indistinguishable from framework plumbing
class Loop:
    def chat(self, msg): return self.run(self.llm(msg))
    def run(self, cmd): subprocess.run(cmd, shell=True)   # NOT flagged
```

```typescript
// r02 — COVERED
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  await fs.writeFile(req.params.path, req.params.content);  // flagged
});
```


## What scan verifies

For a consequential sink reachable from an agent tool boundary, scan answers
three questions about the guard that precedes it.

### 1. Does a guard exist?

Lexical match against 145 guard patterns covering Actenon, OAuth, JWT, OPA,
Casbin, Cedar, MCP-native elicitation, LangChain human-in-the-loop, and common
naming conventions. Vendor-neutral by construction: a codebase with its own
guard vocabulary configures it and gets a clean scan.

### 2. Does the guard dominate the sink?

A guard only protects a sink if it lies on **every** path to it. Scan walks the
guard's ancestors and rejects it when the guard sits in a branch the sink does
not share:

| Defeated pattern | Benchmark case |
|---|---|
| `if False:` around the guard | `s01_if_false.py` |
| `if cfg.enforce:` — guard behind a config flag | `s03_cfg_enforce.py` |
| guard only in an `except` handler | `s04_except_guard.py` |
| guard placed *after* the sink | `s05_guard_after.py` |
| guard inside a nested function or lambda | — |

Dominance is the check that catches guards which exist, read correctly in
review, and never run.

**Implementation note (verified by reading
[`actenon_scan/detectors/guards.py`](../actenon_scan/detectors/guards.py),
`_build_parent_map` + `_dominates`):** the dominance check is **AST ancestry
(lexical), not CFG dominance.** There is no control-flow graph. The
implementation builds a `parent_map` from `ast.iter_child_nodes` on the
sink's enclosing function only, then walks the guard call's syntactic
ancestor chain and rejects the guard if any ancestor is an `ast.If`,
`ast.ExceptHandler`, `ast.Try` (with a swallowing handler), or a nested
`ast.FunctionDef`/`AsyncFunctionDef`/`ast.Lambda` that the sink is not
also inside. This is a sound over-approximation for in-function lexical
contexts but it is **not** a path-sensitive CFG. Consequences:

- **Same-function guards dominate** when they share the sink's lexical
  ancestor chain (the common case — `authorize(); sink()`).
- **Guards in `if`/`else`/`except`/`finally`/nested-function contexts the
  sink is not also inside are rejected.** All four soundness cases above.
- **The check is per-function.** The `parent_map` is built on the sink's
  enclosing function only. A guard in a different function body cannot
  dominate the sink — see "Cross-file guard protection" below.

### 3. Is the guard's result actually enforced?

A guard that returns a decision which is then discarded enforces nothing
(`s06_result_discarded.py`). Scan distinguishes:

- **assert-style** guards (`authorize`, `require_*`, `enforce_*`, `verify_pccb`,
  `ctx.elicit`, …) — conventionally raise on failure, so a discarded return
  value is normal and correct;
- **predicate-style** guards (`check_permission`, `has_role`, …) — return a
  value that must be branched on. Discarding it is a `-WEAK` finding.

---

## What scan cannot verify

### The central limitation: parameter binding

Scan can tell you a guard exists and dominates. It **cannot** tell you the
guard authorizes *this* action on *these* parameters.

The obstacle is not implementation effort. It is that the correct idioms and
the defeated ones are syntactically identical. Consider four call sites, all
guarding `stripe.Refund.create(payment_intent=pi)`:

```python
authorize("refund")                              # correct — authorize by action name
casbin_enforce("user", "record", "delete")       # correct — Casbin subject/object/action
verify_pccb(proof, intent, action)               # correct — Actenon's own PCCB pattern
authorize(other_payment_intent)                  # DEFEATED — authorizes the wrong object
```

Not one of them shares an identifier with the sink. A binding rule strict
enough to flag the fourth flags the first three, and the first three are how
real authorization code is written. Scan therefore exempts assert-style guards
from binding intersection, and the fourth case goes undetected. This is pinned
as a known limitation in `tests/test_counterfeit_binding.py`.

Two narrower things scan *does* catch:

- **Predicate-style guards** are still binding-checked. A `check_permission`
  that inspects one variable while the sink acts on another is `-UNBOUND`.
- **Counterfeit binding** — a guard passing variables that *appear* to carry
  runtime data, where every one of them provably resolves to a compile-time
  constant (`attacker = "evil_intent"; authorize(attacker)`). This is
  soundness case `s02_unbound.py`. It is separable precisely because the
  legitimate idioms above either pass no variables at all, or pass real
  function parameters.

The rule is deliberately conservative: an argument scan cannot resolve — an
attribute, a call result, a global, a loop variable — is treated as genuine
data-dependence and the guard passes. A false `-UNBOUND` on a correct guard
costs more than a missed one.

### Why Actenon's own guard pattern is the clearest example

This limitation surfaced from an unexpected direction, and it is worth stating
plainly rather than burying.

Actenon's thesis is that authorization must be **bound to the exact action and
its parameters** — that upstream approval of "a refund" is not approval of
*this* refund for *this* amount to *this* account. That is the execution gap.

Actenon's own recommended guard is:

```python
verify_pccb(proof, intent, action)
stripe.Refund.create(amount=amount)
```

The binding this pattern asserts is real. It is *cryptographic*: the proof
commits to the action, the target, and the parameter values, and the kernel
rejects it if any of them differ at execution time. But that commitment lives
**inside the proof object**. At the call site there is nothing to read — three
opaque variables, and a sink that shares none of them. A static analyser
looking at this code sees exactly what it sees in the defeated case.

So: **scan cannot verify the property Actenon's thesis is built on, in
Actenon's own idiom.**

That is not a defect in scan, and it does not weaken the thesis. It sharpens
it. The binding is cryptographic, and cryptography is a runtime property —
you verify a signature by checking it, not by reading the code that checks it.
Static analysis can establish that a guard *exists* and that it *runs on every
path*; it cannot establish that the guard is *bound*. The gap between those two
is not a gap in tooling maturity. It is the gap the runtime kernel exists to
close.

The honest framing, which belongs in any argument about scan's scope:

> Static analysis can prove a guard is present and unavoidable. It cannot
> prove the guard is bound to the action it precedes. That binding is
> cryptographic, and it can only be checked at the moment of execution.

Scan is the reconnaissance instrument: it finds every place a consequential
action is reachable and tells you whether *anything* stands in front of it.
Deciding whether that thing is bound to the action is the kernel's job. The
two tools answer different questions, and the reason they must both exist is
visible in this limitation rather than in spite of it.

---

## Other coverage boundaries

### Agent-boundary recall

Scan recognises MCP tool decorators, LangChain `@tool` and `BaseTool`
subclasses, OpenAI `@function_tool`, and CrewAI tool patterns. It also
recognises two boundaries that carry no decorator:

- **action/observation dispatch** — a sink that executes a payload carried by
  a parameter annotated as an action type (`subprocess.run(action.command)`
  where `action: CmdRunAction`);
- **raw tool-schema dispatch** — a sink in a branch selected by a tool name
  the module declares in an LLM tool-schema literal.

Both require dataflow, not naming: the sink must consume the action's payload
attribute, or sit in the branch the declared name selects. Fifteen negative
cases in `tests/test_undecorated_boundaries.py` pin the near-misses — an
unannotated parameter called `action`, a string-dispatch function with no
schema, a sink elsewhere in the dispatcher — that must not fire.

**Both were measured before shipping and both detect nothing on the current
corpus.** Detection-only runs across 7,359 files of ten agent repos produced
zero candidates for each, and a re-scan after wiring them in produced zero
findings. They moved the benchmark from 4/7 to 6/7 on synthetic fixtures
alone. They are shipped because the measured precision cost is exactly zero
and both are real architectures — but their real-world recall contribution is
**unproven, not demonstrated**. Read 6/7 accordingly.

**Custom agent loops (`r05`) remain undetected, deliberately.** The candidate
strategy — "LLM output flows into a sink" — was measured and rejected: a
ten-sample hand-triage returned 10/10 false positives against a 5% threshold.
The signal decomposes into "this module talks to an LLM" and "this function
runs something it was passed", and agent frameworks are built almost entirely
from code satisfying both; the triage caught build tooling, example scripts,
and above all framework message-passing plumbing. Closing r05 needs real
interprocedural dataflow, not a better vocabulary. Full triage table in
`FINDINGS.md`.

### Interprocedural flow

**Per-file scan (when the repo layer is disabled with
`--no-repository-analysis`, or when scanning a single file):** Analysis is
per-function. A guard in a caller does not protect a sink in a callee, and
scan will report the callee's sink as unguarded. This produces false
positives on codebases that centralise authorization at a dispatch layer.

**Repository-level augmentation (ON by default since commit `25ee4f9`,
first released in v1.5.0 — PyPI v1.4.0 does not have it; opt out with `--no-repository-analysis`):**
When enabled, scan builds a repository symbol index, an interprocedural call
graph with explicit `RESOLVED`/`HEURISTIC`/`UNRESOLVED` edge certainty, and
propagates function effect summaries through SCCs to a fixed point. This
layer:

- Catches sinks in helpers that are only reachable via transitive calls
  (e.g. `@tool agent_action → layer_one → layer_two → subprocess.run`).
  The per-file scan misses these because the sink-bearing function isn't
  itself agent-reachable; the repository layer proves reachability via
  the call chain.
- Augments existing per-file findings with the call-chain evidence in
  `reachability_reason` (e.g. `transitive:agent_action → layer_one →
  layer_two`).
- **Never suppresses per-file findings.** Existing per-file findings are
  always preserved; the repository layer only adds new findings or
  augments existing ones.
- Emits new findings only when the transitive path is fully `RESOLVED`.
  Paths with `HEURISTIC` edges are recorded as evidence but do not
  produce new findings (conservative — never silently promote unknown
  to safe).
- Records any analysis error in `analysis_errors` under the
  `<repository-analysis>` file marker, never silently swallowing failures.

See `tests/adversarial/test_transitive_reachability.py` for the pinned
guarantees. The repository layer is **partial** — see the architecture
documentation for what it does and does not model:
`docs/ARCHITECTURE.md#repository-layer`.

### Cross-file guard protection

**NOT detected.** A guard in file A (the caller) does **not** protect a
sink in file B (the callee), even when the repository layer resolves the
transitive call edge that makes the sink agent-reachable. The guard
check is per-function (see "Does the guard dominate the sink?" above):
the `parent_map` is built on the sink's enclosing function only, so a
guard in a different function body — let alone a different file — is
invisible to the dominance walk.

This was verified by test (Phase 6.2, on actenon-scan 1.4.0):

- `caller.py` defines a `@tool()`-decorated `my_tool(target)` that calls
  `authorize("delete")` (a default guard pattern) **before** calling
  `helper(target)` imported from `callee.py`.
- `callee.py` defines `helper(path)` whose body contains the sink
  `os.remove(path)`.

```
$ actenon-scan scan /tmp/p6_cross_file_test
Your agent can reach 1 consequential action without a dominating authorization check.

  DATA LOSS        1   remove

Most exposed: callee.py:6  remove()
  Reachable by:              transitive:caller.my_tool → callee.helper
  Consequence:               DATA LOSS
  Guard evidence:            none found on the analysed path
  Model-controlled inputs:   path
  Rule:                      DATA-DELETE-OS
  Severity:                  medium (sink match: high)

1 findings in 2 files (0.07s)

Repository analysis: 1 transitively-reachable sink caught (would have been
missed by per-file scan); 0 unresolved agent-entrypoint calls not followed
(dynamic dispatch / external modules).
```

Two facts are visible in this output:

1. **The repository layer DID resolve the cross-file call edge.** The
   finding is emitted with `Reachable by: transitive:caller.my_tool →
   callee.helper`. The repo layer lifted the sink in `callee.helper`
   to agent-reachable via the `@tool` entrypoint in `caller.my_tool`.
   (`--no-repository-analysis` produces **0 findings** — the per-file
   scan misses the sink entirely because `helper` is not
   `@tool`-decorated.)
2. **The guard in `caller.my_tool` is NOT detected as protecting the
   sink in `callee.helper`.** `Guard evidence: none found on the
   analysed path`. The dominance walk runs on `callee.helper`'s AST,
   where no guard call exists; the `authorize("delete")` call in
   `caller.my_tool` is in a different function body (and a different
   file) and is therefore invisible to the per-function parent_map.

This is the same root cause as the same-class-method limitation: the
guard check is per-function, the repo layer resolves call edges, and
the two never meet. Closing this needs an interprocedural dominance
check that walks the call chain the repo layer already resolved —
currently out of scope. Pinned here as a documented limitation, not a
silent miss.

### Dynamic dispatch

`getattr(obj, name)()`, registry lookups, and plugin systems are invisible.

### Language support

Python, TypeScript/JavaScript, and Go. Files in other languages are
reported as **unsupported**, never counted as clean — silence must never
imply safety. Go requires the `[go]` extra (`pip install actenon-scan[go]`);
TypeScript requires the `[typescript]` extra.

### Per-language sink family matrix

| Family | Python | TypeScript | Go | Notes |
|--------|--------|------------|-----|-------|
| Shell execution | EXEC-SHELL | EXEC-SHELL | EXEC-SHELL-GO | Go includes syscall.Exec/ForkExec |
| File deletion | DATA-DELETE-FILE | DATA-DELETE-FILE | DATA-DELETE-OS-GO | TS uses same rule IDs as Python |
| File write | FILE-WRITE | FILE-WRITE | FILE-WRITE-GO | |
| Network egress | NET-EGRESS | NET-EGRESS | NET-EGRESS-GO | |
| SQL destruction | DATA-DELETE-SQL | DATA-DELETE-SQL | DATA-DELETE-SQL-GO | Go covers database/sql, sqlx, pgx |
| Payments (Stripe) | PAY-STRIPE-REFUND | PAY-STRIPE-REFUND | PAY-STRIPE-REFUND-GO | TS uses same rule IDs as Python |
| Payments (generic) | PAY-GENERIC-REFUND | PAY-GENERIC-REFUND | PAY-GENERIC-REFUND-GO | TS uses same rule IDs as Python |
| Secret read | SECRET-READ | SECRET-READ | SECRET-READ-GO | Cloud SDK method names only. os.Getenv/process.env excluded. |
| Provider SDK | PROVIDER-SDK-CALL | PROVIDER-SDK-CALL | PROVIDER-SDK-CALL-GO | TS uses same rule IDs as Python |
| Permission change | — | — | — | Proposed as future cross-language family. os.Chmod/os.Chown not in any language. |

**Gaps are explicitly registered.** The parity test in
`tests/test_go_parity.py` fails when a family exists in one language and
not another without a registered reason. A future rule added to Python
only will produce a red test, not a quiet gap.

---

## Severity of exec and file sinks (Python)

EXEC-SHELL, EXEC-CODE, FILE-WRITE, FILE-OPEN-WRITE, DATA-DELETE-OS and
DATA-DELETE-FILE are MEDIUM by default and HIGH when the command, code or path
argument (or, for `Path` methods, the receiver) derives from a parameter of
the enclosing function (`escalate_when` type `derives_from_param`). The check
follows the value through local assignments, `for` targets, `with ... as` and
calls that take a tainted argument; a hash digest (`.hexdigest()`,
`.digest()`) or `len`/`int`/`float`/`bool` ends the flow. `self.<attr>` is
not followed.

This is the rule the repository-mutation section states below, applied to
exec and file sinks. A constant command (`subprocess.run(["pbpaste"])`), a
command read from configuration, or a write to a fixed or hash-named path is
still reported, at MEDIUM. A value that only reaches a non-target argument
(stdin data passed with `input=`, content written to a fixed path) does not
escalate.

Limits: the check is intra-procedural. A parameter that reaches the sink only
through another function's return value is followed (calls propagate), but a
value stored on `self` in one method and used in another is not.

## Exposure: whose argument, and is it on by default?

**Parameters raise severity only in tool handlers.** `derives_from_param`
escalates to HIGH only when the sink's own function is the tool entry point
(decorated or wrapped tool, tools-list entry, schema or action dispatch,
dynamic registration, method of an LLM tool base class). Same-class helpers,
transitively reached functions and workflow steps (`Action`, `AgentAction`,
`BaseAction`) are still reported, at the rule's base severity. The cost: a
workflow step that runs model-written code (MetaGPT `SimpleRunCode`) is MEDIUM.

**Two configuration bounds go to the capability inventory (`abom`,
GUARD_FOUND) instead of findings**, each only when proven from source:

- *Read-only by default* (Python): an `if <read-only>: raise|return` dominates
  the sink, and the modules beside it start read-only. An opt-in
  `--allow-write` flag proves that; an opt-in `--read-only` flag disproves it.
- *Confined to a configured root* (Python, Go): symlinks are resolved, a
  containment check against a configured root exits on failure, and the checked
  value is the one used. In Go the validator may live in another file of the
  package, and its error must be checked.

These are deployment bounds, not authorization: a deletion inside the root, or
with writes switched on, is still ungated. The inventory entry says which bound
applied. TypeScript confinement and read-only gates are not recognised, so
those sinks stay findings.

## Round 4: receivers, SQL verbs, helpers

- **`client.*` / `session.*` egress needs an HTTP client**: one that traces to
  an HTTP library (import, binding, `with`, annotation, or a same-module
  function returning one), or a call shaped like HTTP (URL or `/path`
  argument, `json=`, `headers=`, ...). A cache or ORM `client.delete(key)` is
  no longer egress. No rule covers key-value cache deletion, so it is not
  reported at all.
- **SQL is classified by its verb.** `DELETE`/`DROP` text is DATA-DELETE-SQL,
  other writes are DATABASE-MUTATE, and a read whose text is built from a
  parameter is SQL-READ-DYNAMIC (MEDIUM). A statement whose verb is unknown
  (the caller supplies the text) stays DATA-DELETE-SQL. Some drivers run
  stacked statements, so an unquoted parameter inside a SELECT can still
  carry a second statement; the MEDIUM finding stands for that.
- **A tool method that another entry method calls through `self` is a helper.**
  It is reported, and is HIGH only for a parameter the caller fills with a
  model-supplied value. `_run`/`_arun` and similar pairs both stay entry points.
- **Same-module functions are followed one level.** The flow ends only when no
  return value can carry the argument; closures, generators and values stored
  by mutation count as carrying it. The only library call that ends a flow is
  `mimetypes.guess_extension` (a fixed table). Response headers and bodies
  never do.

Known gap: a file is analysed only if it contains one of a list of sink words.
A tool whose only sink is `client.post(...)` on a client imported from another
module, with no HTTP library named in the file, is not analysed.

## Reading the benchmark honestly

The scores are not interchangeable, and only some of them are hard gates.

- **Precision (11/11)** must stay at 100%. A precision regression fails the
  build. False positives are how a security tool gets uninstalled.
- **Soundness (6/6)** counts defeated-guard patterns that scan correctly
  refuses to accept.
- **Recall (synthetic) (4/7)** counts agent architectures scan can see on
  fixture files. Informational only — a number that moves on synthetic
  fixtures without a corresponding real-world true positive encodes
  capability that does not exist.
- **Recall (corpus-demonstrated) (3/7)** counts architectures with a
  hand-triaged true positive on a pinned commit of a real repository.
  This is the number that gates CI. It ratchets: it may not decrease.

One discipline matters more than the numbers: **the fixtures are the
specification.** A benchmark case may be changed when it was wrong about the
world, never to match what the code happens to do. `s02_unbound.py` was once
rewritten from `authorize(attacker)` into an all-literal guard call so a
candidate rule would pass it. The score read 6/6 and the original defect was
still undetected — and the rule that "passed" it also flagged
`casbin_enforce("user", "record", "delete")`, a correct Casbin call, as
unbound. A benchmark edited to fit the implementation measures nothing.

## Closed: the guard false-negative class (v0.7.0)

Recorded because the *reason* it was wrong outlives the fix.

Guard style used to be inferred from the guard's **name**. Names in a fixed
assert-style list (`authorize`, `require_*`, `enforce_*`, …) were assumed to
raise on failure, so discarding their return value was fine. Everything else
was predicate-style and had to be branched on.

Name-based classification cannot work, because the same name is written both
ways in real code:

```python
def check_permission(user, action):     # boolean-style
    return user.role in ALLOWED         # discarding this enforces NOTHING

def check_permission(user, action):     # assert-style
    if user.role not in ALLOWED:
        raise PermissionError           # discarding this is correct
```

`check_permission` was on the assert-style list, so the first form — a real
defect — was reported clean. That is a false negative in the one place a
security tool must not have one: a guard that runs, returns "no", and is
ignored.

v0.7.0 resolves guards **by definition** instead. When the guard is defined in
the scanned module its AST decides: contains a `raise` → assert-style; returns
a value and never raises → boolean-style, so a discarded result is `-WEAK`;
both → assert-style, because the raise dominates.

When the guard is imported and cannot be resolved, a deliberately **narrow**
name heuristic applies. `check_permission`, `check_access`, `check_auth` and
`verify_token` are excluded from it: they are ambiguous names that could
return a bool. Per the operating rule that **ambiguity resolves to WEAK, never
to clean**, an unresolvable ambiguous guard is reported WEAK rather than
assumed safe.

All six cases now behave correctly, including the imported-and-unresolvable
one. The general lesson is the transferable part: **a guard's contract is a
property of its body, not of its name**, and where the body cannot be seen the
safe default is to doubt it.

## Negative result: custom agent loop detection (r05)

The custom agent loop strategy (2.1) was rejected after detection-only
pre-triage on a 9-repo corpus. It produced 10/10 false positives across
autogen wsbridge, agno A2A, semantic-kernel process routing, and OpenHands
integrations. The dominant category was framework message-passing plumbing —
`send_message` on internal event buses — which the heuristic matched because
the signal decomposes into "module talks to an LLM" and "function runs what
it was passed", which describes most of an agent framework.

This is a useful negative result. The custom agent loop pattern is too broad
to distinguish from framework internals without interprocedural dataflow
analysis. The strategy is recorded as not-yet-viable rather than abandoned;
a future version with interprocedural analysis may revisit it.

## NOT COVERED: LLM output reaching a sink (`LLM_OUTPUT_TO_SINK`)

**Mechanism:** the model's `assistant_reply` (or equivalent LLM-generated
text) flows directly to a sink — `eval()`, `exec()`, `subprocess.run(...,
shell=True)`, `os.system(...)` — without going through a recognised tool
boundary (`@tool`, `@mcp.tool`, `BaseTool._run`, etc.). The agent loop
calls the model, gets a string back, and passes it to the sink inside an
output handler or dispatcher that is not itself in the recognised
entrypoint vocabulary.

**Status: NOT COVERED.** The scanner's reachability model is
entrypoint-anchored: a sink is agent-reachable only if a recognised
`@tool` / `BaseTool` / `setRequestHandler` boundary sits at the head of
the path. The path from the LLM output string through a non-`@tool`
output handler to a sink does not pass through a recognised boundary and
is therefore not resolved by the per-file reachability detector or by
the repository-layer call graph (the call crosses a class boundary via
a different receiver type). This is the r05 negative result above, now
named explicitly.

**The sink itself is still matched.** The rule for the sink (`EXEC-CODE`
for `eval()`, `EXEC-SHELL` for `subprocess`, etc.) fires on the call
expression inside the function body. What does NOT happen is the
**reachability lift**: the sink is reported only if its enclosing
function is itself in the recognised entrypoint vocabulary. In the
canonical case (an output handler that is not `@tool`-decorated), the
sink fires neither in the per-file pass nor via the repo layer's
transitive reachability.

### Motivating example: CVE-2024-21552 (SuperAGI `eval()`)

The motivating real-world case is
[CVE-2024-21552](https://nvd.nist.gov/vuln/detail/CVE-2024-21552)
(CVSS 9.8; public since 2024; NVD lists all versions of SuperAGI
affected, no remediation). The vulnerable code is at
`superagi/agent/output_handler.py:180`:

```python
# ReplaceTaskOutputHandler.handle calls eval(assistant_reply) at line 180
class ReplaceTaskOutputHandler(ToolOutputHandler):
    def handle(self, assistant_reply: str):
        ...
        result = eval(assistant_reply)   # noqa — the vulnerable sink
```

`assistant_reply` is the LLM's output string. The handler is not a
`@tool`-decorated entrypoint; the call path from the agent's chat loop
through `ToolOutputHandler.handle_tool_response(...)` to `eval(...)`
does not pass through any boundary the scanner recognises. The `EXEC-CODE`
rule matches the `eval(...)` call expression, but the sink is reported
as agent-reachable only when its enclosing function is a recognised
entrypoint — which `ReplaceTaskOutputHandler.handle` is not.

This case is `idx=153` in
[`research/reachability-ground-truth/labels.json`](../research/reachability-ground-truth/labels.json).
The hand-triage labelled it `AGENT_REACHABLE` (the most severe case in
the 160-case sample); the scanner marked `actenon_detected: false` for
the reachability lift (the `eval()` sink fired, but the path from the
LLM output to the sink was not resolved). The full rediscovery note is
in
[`research/reachability-ground-truth/REDISCOVERY-CVE-2024-21552.md`](../research/reachability-ground-truth/REDISCOVERY-CVE-2024-21552.md).

**Honest framing:** "Actenon Scan found CVE-2024-21552" is **false**.
The scanner matched the `eval()` sink (the `EXEC-CODE` rule fires). A
human adjudicator found the path from the LLM output to the sink. The
scanner does not detect the `LLM_OUTPUT_TO_SINK` mechanism and does not
claim to. This limitation is the open challenge for a future
interprocedural-dataflow pass.

### Open challenge fixture (CHALLENGE-005) — proposed, not yet filed

A challenge fixture should be filed at
`tests/challenge/CHALLENGE-005.yml` (and a paired Python fixture
`tests/challenge/CHALLENGE-005.py`) recording the `LLM_OUTPUT_TO_SINK`
mechanism as **expected-fail**. The proposed metadata:

```yaml
# tests/challenge/CHALLENGE-005.yml — proposed, not yet filed.
# This documentation pass (Phase 6) modifies only README.md and
# docs/COVERAGE.md; the fixture file is out of scope here and must be
# added in a follow-up that is allowed to touch tests/challenge/.
issue: 0           # 0 = seeded by maintainers, not from a GitHub issue
submitter: actenon
class: missed-sink
language: python
title: "LLM output flows to eval() — mechanism LLM_OUTPUT_TO_SINK (CVE-2024-21552 shape)"
description: >
  A non-@tool output handler class receives the LLM's assistant_reply
  string and passes it directly to eval() (or exec(), or
  subprocess.run(..., shell=True)). The scanner's entrypoint-anchored
  reachability model does not recognise the output-handler method as an
  agent boundary; the EXEC-CODE rule fires on the eval() call but the
  sink is not lifted to agent-reachable. Motivating real-world case:
  CVE-2024-21552 in SuperAGI (superagi/agent/output_handler.py:180).
expected: finding
rule_id: EXEC-CODE
status: open
note: >
  NOT COVERED. See docs/COVERAGE.md "LLM output reaching a sink
  (LLM_OUTPUT_TO_SINK)" and the rediscovery note at
  research/reachability-ground-truth/REDISCOVERY-CVE-2024-21552.md.
  Closing this challenge needs real interprocedural dataflow from the
  LLM-output string to the sink, not a better vocabulary.
```

The paired fixture (`CHALLENGE-005.py`) should be a non-`@tool` class
with a `handle(assistant_reply)` method that calls
`eval(assistant_reply)`, plus an `agent_loop()` that calls the model
and dispatches via the handler — no `@tool`/`@mcp.tool`/`BaseTool`
decorator anywhere on the path. The expected scan output is **clean**
(0 findings) because the sink is not lifted to agent-reachable; the
challenge asserts that this is the documented behaviour, not a silent
miss.

**This fixture is not yet filed.** Phase 6 modified only README.md and
docs/COVERAGE.md. The fixture file should be added in a follow-up that
is allowed to touch `tests/challenge/`.

## r06: action/observation classes (OpenHands)

The r06 fixture models OpenHands' `CmdRunAction` shape: a dataclass with
command/code/path fields consumed by a dispatcher method (`run_action`,
`execute_action`). OpenHands has restructured away from this shape in its
current main branch. The fixture is marked **historical** — it tests a
pattern that was common in agent frameworks and may reappear. It is excluded
from the synthetic recall denominator (7 → 6 effective) because the pattern
no longer exists in the primary reference implementation. The detector code
remains active and may fire on codebases that use the action/observation
pattern.

## r07: raw tool-schema dispatch

The r07 detector (raw tool-schema dispatch) is active but produces zero
candidates on the 7,354-file corpus. It costs exactly zero precision. It
remains in the codebase because a codebase not in the corpus may use the
pattern. It simply does not count toward corpus-demonstrated recall until it
produces a hand-triaged true positive.

**TypeScript/JavaScript.** r07 is also recognised in TS/JS: a sink in the
`if` consequence or `case` body selected by a tool name the file declares in a
`{ name, inputSchema | input_schema | parameters | args_schema }` literal (or
the nested OpenAI `{ type, function: { name } }` form). The TS check is
stricter than the Python one: an `else` branch never counts, a negated
condition never counts, `parameters: [...]` is a parameter list rather than a
schema, and containment uses the sink's exact position. It is per-function: a
dispatch branch that calls a helper in another module is not lifted.

The motivating case is a hand-written MCP server (JSON-RPC over stdio, no SDK
import) whose `save_skill` tool coding agents called 31 times, with every
later read returning the saved bytes. The Python detector already flagged a
transliteration of it; the TS detector reported nothing. On the ten
TS-bearing corpus repositories it changes no finding. The evidence is a
private repository, so it is not corpus evidence and r07 stays PARTIAL. See
`research/rapsheet-behaviour/`.

## Work Order 1 — repository_mutation coverage

### REPOSITORY-MUTATION (PyGithub)

Status: PARTIAL — detector fires on fixtures, no corpus true positive yet.

The rule matches PyGithub mutation methods (`create_file`, `update_file`,
`delete_file`, `create_git_release`, `create_git_tag`, `create_git_ref`,
`create_pull`, `get_git_ref.delete`, `edit`, `delete`) gated by
receiver-origin evidence: the receiver chain must trace to a `Github(...)`
constructor OR include a PyGithub accessor segment (`get_repo`,
`get_organization`, `get_user`, `get_git_ref`, `get_branch`).

The origin gate prevents false positives on non-GitHub objects that happen
to have a method with the same name (e.g., a `FileSystem.create_file()`
domain object).

Covered forms (fixture-verified):
- `github = Github("token"); github.get_repo(repo).create_file(...)` (local var)
- `self.github = Github("token"); self.github.get_repo(repo).delete_file(...)` (instance attr)
- `Github("token").get_repo(repo).create_file(...)` (inline constructor — covered by origin resolver)

Not yet covered (recorded as residual risk):
- GitLab and Bitbucket equivalents — no real-world occurrence validated.
  Recorded as UNVALIDATED.

### GITHUB-REST-MUTATION (raw REST)

Status: PARTIAL — detector fires on fixtures, no corpus true positive yet.

The rule matches `requests/httpx/aiohttp` calls with mutation methods
(POST/PUT/PATCH/DELETE) to `api.github.com` URLs containing mutation path
suffixes (`/contents`, `/git/refs`, `/git/tags`, `/releases`, `/pulls`,
`/merges`, `/branches`, `/git/commits`, `/git/trees`, `/git/blobs`).

GET/HEAD requests are excluded (read-only). POST to non-GitHub hosts is
excluded. POST to GitHub non-mutation paths (e.g., `/user/starred`) is
excluded.

### GIT-MUTATE (GitPython + shell git)

Status: COVERED — fires on corpus (SuperAGI true positive).

The existing GIT-MUTATE rule covers GitPython `repo.push`, `repo.commit`,
`repo.reset`, `repo.index.commit`, `remote.push`, `git.push`, `git.commit`,
`git.reset`. Force-push (`git push --force`) is covered via shell execution
detection (EXEC-SHELL) — no duplicate REPOSITORY-MUTATION finding is
emitted because the shell path is already fully covered.

### GitHub CLI (gh)

Status: COVERED (via EXEC-SHELL).

`gh repo create`, `gh pr merge`, `gh release create`, `gh api`, and
`git push --force` are all detected by the existing EXEC-SHELL rule. No
duplicate REPOSITORY-MUTATION finding is emitted (Part 3.4 — the shell
path adds no distinct actionable information beyond EXEC-SHELL).

### Severity

HIGH:
- delete repository content (`delete_file`, `get_git_ref.delete`)
- delete refs
- force-push (via EXEC-SHELL / GIT-MUTATE)
- merge into a model-controlled branch
- publish a release (`create_git_release`)
- create or update executable workflow content (`.github/workflows/*.yml`)
- mutate a branch selected by the model (caller-controlled `branch` parameter)

MEDIUM:
- write content to a fixed non-production branch
- create a draft or non-executing repository object

Severity is bound to whether the target parameter (branch, ref, path) is
caller-controlled. The `escalate_when` mechanism (arg_is_tainted) is used
to escalate from MEDIUM to HIGH when the branch/ref/path argument derives
from a function parameter. Constant targets are not escalated.

### Caller-controlled parameters

For repository findings, model-controlled arguments are recorded in the
finding's call_text:
- repository, owner, path, content, branch, ref, sha, tag, release name,
  merge target, pull-request number, force flag

Only parameters that derive from the tool function's signature (via the
`arg_is_tainted` check) are claimed as caller-controlled. Constants are
not.

## Work Order 1 — external email coverage

### Standard library SMTP

Status: COVERED — fires on fixtures (sendmail + send_message + SMTP_SSL).

The existing COMMUNICATION-SEND rule covers:
- `smtp.sendmail(sender, recipients, body)`
- `smtp.send_message(message)` (Part 1 fix — A2A exclusion bound to origin)
- `smtplib.SMTP("host").sendmail(...)` (inline constructor)
- `smtplib.SMTP("host").send_message(...)` (inline constructor)
- `smtplib.SMTP_SSL("host").send_message(...)` (SSL variant — same method name)

### AWS SES

Status: COVERED — fires on fixtures.

- `ses.send_email(Source=..., Destination=..., Message=...)`
- `ses.send_raw_email(RawMessage=...)` (Part 4 — added `send_raw_email` pattern)

### SendGrid

Status: COVERED — fires on fixtures (Part 4).

- `sg = sendgrid.SendGridAPIClient(api_key); sg.send(mail)` — EMAIL-PROVIDER-SEND
  (origin-gated: `send` pattern fires only when receiver traces to
  SendGridAPIClient constructor)
- `sendgrid.SendGridAPIClient(api_key).send(mail)` — inline constructor form

### Resend

Status: COVERED — fires on fixtures (Part 4).

- `resend.Emails.send(email)` — COMMUNICATION-SEND (added `Emails.send` pattern)

### Postmark

Status: COVERED — fires on fixtures.

- `client.send_email(email)` — COMMUNICATION-SEND (matches `send_email` pattern)

### Mailgun

Status: PARTIAL — fires as NET-EGRESS, not as email-specific.

Mailgun's Python SDK uses `requests.post(...)` to `api.mailgun.net`. The
NET-EGRESS rule fires. A Mailgun-specific rule would require URL-pattern
gating (similar to GITHUB-REST-MUTATION). Recorded as PARTIAL because the
finding fires but is not classified as `communication` — it is classified
as `network_egress`. This is acceptable for the campaign because the
finding is still raised; a future refinement could add a
MAILGUN-REST-MUTATION rule.

### A2A vs SMTP distinction

Status: COVERED — A2A excluded by origin, SMTP fires.

The A2A exclusion (Part 1) requires receiver-origin evidence:
- `weather_client = A2AClient(...); weather_client.send_message(...)` → excluded
  (var_types maps weather_client → A2AClient, which is in exclude_receiver_types)
- `A2AClient(...).send_message(...)` → excluded (origin resolver traces to
  A2AClient constructor)
- `smtplib.SMTP("host").send_message(...)` → fires (origin is smtplib.SMTP,
  not in exclude_receiver_types)
- `a2a_client = smtplib.SMTP("host"); a2a_client.send_message(...)` → fires
  (origin is smtplib.SMTP despite the misleading variable name)

## Work Order 1 — campaign target validation

### Pinned corpus scan (Part 5)

The new W01 rules (REPOSITORY-MUTATION, GITHUB-REST-MUTATION,
EMAIL-PROVIDER-SEND) were validated against the pinned campaign
corpus:

| Repo | Category | New W01 findings |
|------|----------|------------------|
| mcp-servers | mcp_server | 0 |
| mcp-python-sdk | mcp_server | 0 |
| github-mcp-server | mcp_server | 2 (Go) — http.Get + os.OpenFile |
| mcp-atlassian | mcp_server | 0 |
| browser-use | application | 0 |
| crewai | framework | 0 |
| semantic-kernel | framework | 0 |
| agno | framework | 0 |
| metagpt | application | 0 |
| superagi | application | 0 |
| requests | control | 0 |
| flask | control | 0 |
| fastapi | control | 0 |
| click | control | 0 |
| rich | control | 0 |

Zero new findings. All 5 control repos at 0. The new rules fire on
fixtures but not on the existing corpus. This is expected: the
pinned corpus repos don't use PyGithub, raw GitHub REST mutation, or
SendGrid/Mailgun SDKs in agent-reachable Python tools.

### Go-based MCP servers (now supported)

The official GitHub MCP server (github/github-mcp-server) implements
its mutation tools in Go. As of v1.1.0, the scanner supports Go via
the `[go]` extra. Re-scanning the pinned SHA (eb088dfe) with
actenon-scan 1.1.0 produces 2 findings across 131 Go files:

- `pkg/github/actions.go:172` — NET-EGRESS-GO (medium): `http.Get(logURL)`
  with an agent-controlled URL.
- `internal/ghmcp/server.go:286` — FILE-WRITE-GO (medium): `os.OpenFile`
  with an agent-controlled path.

The 4 TypeScript files in the repo are frontend UI code and produce no
findings.

### Coverage verdicts for W01 surfaces

| Surface | Status |
|---------|--------|
| PyGithub repository mutation (Python) | PARTIAL — fixture-verified, no corpus TP yet |
| Raw GitHub REST mutation (Python/TS) | PARTIAL — fixture-verified, no corpus TP yet |
| GitPython force-push (Python) | COVERED — GIT-MUTATE, corpus TP (SuperAGI) |
| GitHub CLI shell (Python) | COVERED — EXEC-SHELL, corpus TP |
| SMTP sendmail/send_message (Python) | COVERED — fixture-verified, r08 recall fixture |
| SMTP_SSL send_message (Python) | COVERED — fixture-verified |
| AWS SES send_email/send_raw_email (Python) | COVERED — fixture-verified |
| SendGrid send (Python) | COVERED — fixture-verified (EMAIL-PROVIDER-SEND) |
| Resend Emails.send (Python) | COVERED — fixture-verified |
| Postmark send_email (Python) | COVERED — fixture-verified |
| Mailgun messages.create (Python SDK) | PARTIAL — fixture-verified, SDK not in corpus |
| Mailgun raw HTTP (Python requests) | COVERED — NET-EGRESS |
| Chained psycopg2 execute (Python) | COVERED — fixture-verified (Part 2.9) |
| Go-based MCP mutation tools | COVERED — NET-EGRESS-GO + FILE-WRITE-GO (github-mcp-server) |
| GitLab/Bitbucket equivalents | UNVALIDATED |

### Go guard recognition — what it covers and does not cover

As of v1.1.2, the Go detector recognises guard calls using the same
vocabulary as the Python detector (guards.py), with Go-idiomatic
camelCase matching (e.g., `checkPermission` matches `check_permission`).

**Recognised guard names** (same vocabulary as Python, matched on the
last segment of the call name, case-insensitive, with camelCase support):

- `authorize`, `authenticate`, `authorize_request`, `authorize_action`
- `check_permission`, `check_auth`, `check_authorization`, `check_access`
- `verify`, `validate`, `verify_pccb`, `verify_proof`, `verify_token`
- `guard`, `gate`, `policy_gate`, `policy_check`
- `enforce`, `enforce_policy`, `enforce_permission`, `casbin_enforce`
- `require_auth`, `require_authentication`, `require_authorization`
- `require_admin`, `require_superuser`, `require_api_key`
- `assert_can`, `assert_allowed`, `assert_authorized`, `assert_permitted`
- `elicit`, `confirm`, `human_approval` (MCP/framework approval primitives)
- Prefixes: `assert_*`, `require_*`, `enforce_*`, `must_*`, `ensure_*`
  (both snake_case and camelCase: `assertFoo` matches `assert_foo`)
- Validation guards: any method starting with `validate`, `sanitize`,
  `check`, `verify`, `assert` (after stripping leading underscores)

**Method-call form is supported.** Both `authorize(path)` (bare call) and
`s.auth.Authorize(path)` (method call on a receiver) are recognised. The
match is on the method name (last segment), not the receiver.

**Deliberately excluded:**

- `Allow` — `rate.Limiter.Allow()` from `golang.org/x/time/rate` is
  extremely common in Go and is a rate limiter, not an authorization
  check. Treating it as a guard would suppress real findings, which is
  the failure mode this tool most needs to avoid. A developer whose
  authorizer interface uses `Allow`/`Can`/`HasPermission` should
  register those names via `--guard` or the config file's
  `guard_patterns` key.

**Custom guard names:** Yes, custom guard names can be registered for Go
exactly as for Python — via `actenon-scan init` (which writes
`.actenon-scan.json` with a `guard_patterns` list) or via
`actenon-scan scan . --guard myAllow --guard myCan`. The Go detector
receives the same `guard_patterns` list as the Python detector; there is
no Go-specific registration path. This works for any guard name, including
`Allow`, `Can`, `HasPermission`, or framework-specific names.

**Covered:**
- Assert-style guards (`authorize`, `verify`, `check_permission`, etc.)
  that conventionally panic on failure. For these, binding is NOT
  required — the guard raises regardless of what it inspects.
- Non-assert-style guards whose return value is checked
  (`if err := guard(); err != nil { return }` or `if guard() { ... }`).
  For these, binding IS required — the guard's arguments must share
  identifiers with the sink's.
- Defeated guards: `_ = guard(path)` (error explicitly discarded) is
  classified WEAK, not guarded.
- Dead-branch guards: `if false { guard() }` does not dominate.
- Nested func literal guards: `func() { guard() }()` does not dominate.

**Not covered (known limitations):**
- Cross-file guard resolution: a guard defined in another file is
  classified by name heuristic only (same as Python's unresolvable
  fallback). A locally-defined guard that returns bool but doesn't
  raise will be misclassified as assert-style if its name is in the
  conventional set.
- Go middleware-style guards (HTTP middleware that wraps a handler)
  are not recognised — the guard must be a call in the same function.
- Interface method guards (e.g., `authz.Authorize(ctx, action)`) are
  recognised by method name, not by interface satisfaction.

**False-negative boundary:** if unsure whether a construct counts as a
dominating guard, the scanner does NOT suppress. A false positive (flagging
an guarded sink) is recoverable; a false negative (missing an unguarded
sink) is the failure the scanner exists to prevent.

### Constant-path deletes (Go) — reported, not suppressed

A delete sink whose path is a compile-time constant joined onto a
configuration value — e.g., `os.RemoveAll(filepath.Join(e.Workdir,
"skills"))` — is **reported, not suppressed**.

**Decision:** The tool's stated shape is "agent-controlled intent reaches
consequential actions." The reachability heuristic is file-level (the file
imports an agent framework), so the tool genuinely cannot rule out that
some other call site reaches `Cleanup()` with a model-controlled `Workdir`.
Under-reporting is the worse error for this tool.

**Ranking:** As of v1.1.3, findings with identified model-controlled
inputs rank higher in the "Most exposed" spotlight than those without.
A constant-path delete with no identified model-controlled input will
appear in the finding list but will not be the headline — the headline
goes to a finding the model can actually influence.

This is a different class from the temp-file case (below), where the
argument is provably self-created. A constant-path delete is not
self-created, but it is also not provably model-controlled on the
analysed path. The tool reports it and lets the human reviewer decide.

### Temp-file suppression (Go)

The Go detector suppresses `os.Remove`/`os.RemoveAll` findings when the
argument variable is assigned, within the same function, from
`os.CreateTemp`, `os.MkdirTemp`, or `.Name()` on their result. This is
cleanup of a self-created temp file — the model cannot influence the path.

This suppression is **anchored to the assignment source**, not to the
`defer` keyword or the string "tmp". A model-supplied path that happens to
be deleted in a defer is still a finding.

## Work Order 1.5 — TypeScript guard analysis

Before v1.2.1, TypeScript guard analysis was **lexical**: any guard-pattern
word appearing on any line in the file suppressed every sink below it,
regardless of function boundary, dominance, binding, or result-use. A
comment mentioning "authorize", a string literal containing "unauthorized",
or a variable named `authorizeButton` suppressed every sink below it in
that file. This was unsound — the same class of false confidence that
Python's v1 lexical heuristic had already been replaced with dominance
analysis, but the TS port had not been done.

v1.2.1 replaced the lexical heuristic with strict dominance, binding, and
result-use analysis (640 lines ported from the Python and Go detectors).
The three languages now agree on every defeated-guard variant. See
`tests/test_guard_state_correctness.py` for the cross-language parity
test.

### Corpus exercise

The corpus has 2,168 TypeScript files and 140 sink candidates, but only
**1** sink candidate reached guard analysis (the reachability filter
runs before guard analysis). The TS guard rewrite was therefore exercised
on 1 data point in the corpus. Real-world validation was done on
`modelcontextprotocol/typescript-sdk` (3 appeared, all FALSE_POSITIVE at
the rule-matching level), `langchain-ai/langchainjs` (0 delta), and
`getzep/zep-js` (0 delta).

### TS reachability observation

2,168 TS files yielding 1 sink candidate suggests TS reachability may be
narrow. The TS detector's per-function reachability check requires a
recognised tool registration signal (`setRequestHandler`,
`server.registerTool`, `DynamicStructuredTool`, `execute:`, etc.). Many TS
agent frameworks use patterns not yet recognised. This is a coverage
limitation, not a soundness issue — the scanner is conservative (errs
toward "not reachable" rather than "reachable and unguarded").

Two of those signals were bare substrings and over-matched. `tool(` in a
function body now has to be the `tool(...)` factory itself, not an MCP client
call such as `client.tool("name", args)` or a lookup such as
`registry.tool(id)`. `execute:` (in a function body or near an inline handler)
now has to introduce a function, not an object key such as
`authority: { execute: programs }`. The inline-handler `tool(` check is
unchanged, so `mcp.tool(name, schema, handler)` still resolves.

### Node fs sinks through import bindings

FILE-WRITE and DATA-DELETE-FILE are written as `fs.writeFileSync`,
`fs.promises.rm`, … Calls through any binding of Node's fs module now match:
`import { writeFileSync } from "node:fs"`, `import { rm as remove } from
"fs/promises"`, `import fsp from "node:fs/promises"`, `import * as nodefs from
"fs"`, and the `require` forms. Before this, the most common modern idiom
matched no rule even inside a `setRequestHandler` handler. Resolution follows
the import, not the name: `memfs`, a local module, or a local function called
`writeFileSync` are not fs. Shadowing in nested scopes is not tracked.

### Known false positive: `handler.fetch()` matching NET-EGRESS — FIXED (v1.2.1)

The NET-EGRESS rule matched bare `fetch`, which also matched member expressions
like `handler.fetch(request)` — an MCP HTTP handler entry point that processes
incoming requests, not outbound HTTP egress. This was hidden by the lexical
false-negative suppression (guard words in comments and variable names
suppressed the findings) until v1.2.1 removed it. The guard rewrite correctly
removed the false-negative suppression, exposing the pre-existing rule-matching
false positive.

**Fix (Work Order 1.7):** the NET-EGRESS rule now uses `bare_only_patterns`
for `fetch`. The `fetch` pattern matches only the bare identifier
`fetch(url)` (the global Web API), not member expressions like
`handler.fetch()`. Other qualified patterns (`axios.post`, `http.request`,
etc.) are unaffected. Limitation: `window.fetch` and `globalThis.fetch`
(which ARE the global) also don't match; these are rare in agent code.
Aliased imports (`import { fetch as f }` → `f(url)`) are not caught by
name-based matching regardless of this fix.

### Known issue: `exec` and `spawn` bare patterns (not yet fixed)

The EXEC-SHELL rule has bare-identifier patterns `"exec"` and `"spawn"` that
use the same `endswith` matching as `fetch` did. These can match member
expressions on unrelated objects:

- `"exec"` matches `RegExp.prototype.exec(str)` — a regex match, not shell
  execution. If an agent-reachable function calls `regex.exec(userInput)`,
  it would false-positive as EXEC-SHELL.
- `"spawn"` matches `Worker.spawn()` or similar — uncommon in agent code
  but potentially a false positive.

Not fixed in this work order. The fix is the same `bare_only_patterns`
mechanism used for `fetch`, but applying it to `exec` and `spawn` requires
verifying that `child_process.exec` and `child_process.spawn` (which ARE
shell execution) are still caught — they have explicit qualified patterns
(`"child_process.exec"`, `"child_process.spawn"`) so they would still
match even with `bare_only`. Registered as a known issue; fix deferred to
avoid expanding this work order's scope.


## Tier classification rule (Work Order 2.1, Item 2b)

**General rule:** a file is classified as `example` tier when it lives
in a directory whose purpose is documentation, tutorials, samples, or
demos — not production code. The decision is based on the directory
name, not the file content.

**Recognised example paths:**
`/examples/`, `/example/`, `/cookbook/`, `/recipes/`, `/samples/`,
`/sample/`, `/docs/`, `/doc/`, `/documentation/`, `/docs_src/`,
`/doc_src/`, `/tutorials/`, `/tutorial/`, `/benchmarks/`, `/benchmark/`,
`/demo/`, `/demos/`

**Decision on `/docs_src/` (dated 2026-07-29):** FastAPI uses
`docs_src/` to store the source code that appears in its documentation
blocks. These files are both executable and documented — they run as
part of the docs build, and their content appears verbatim in the
 rendered documentation. The general rule classifies directories whose
purpose is documentation as example tier. `docs_src/` satisfies this
criterion: its purpose is documentation source, not production code.

This decision was made independently of whether FastAPI produced
findings. The path was added because `docs_src/` is a documentation
source directory, matching the general rule. Had FastAPI produced zero
findings, the path would still have been added — the rule is about
purpose, not outcome.

**Principle for future paths:** when a new directory name is encountered,
classify it by its purpose in the repository, not by whether findings
appear in it. If the directory's content is documentation, tutorials,
samples, or demos, it is example tier. If it is production code, it is
production tier. When uncertain, default to production tier — a false
example classification hides a real finding; a false production
classification produces a reviewable finding.

## Resource-boundary entry points (Work Order 2, Phase 3)

Resource-boundary entry points are web-framework route handlers and CLI
commands that receive external input. They are a different entry-point
class from agent tool handlers but equally consequential.

### Task 4c reconciliation: bare-verb removal + opt-in gating

**Decision (recorded here because two sessions disagreed):**

- **Session two** removed bare decorator names (`@get`, `@post`, `@patch`,
  etc.) from `resource_boundary_decorators` and gated the signal behind
  `--resource-boundary`. Reasoning: `@patch` from `unittest.mock` scored
  HIGH as a web route; bare names match any decorator with that name in
  any codebase.

- **Session three** declined, reasoning that removal drops genuine
  routers like `org_router.get` — a custom router object named
  `org_router` with a `.get` method is a real route handler.

- **Reconciliation (this session):** Both are partly right. The fix is:
  (a) keep **qualified forms** only (`app.get`, `router.post`,
  `bp.route`, `blueprint.route`, and custom routers like
  `org_router.get` — any `*.get`/`*.post`/etc. pattern);
  (b) remove **bare forms** (`get`, `post`, `put`, `delete`, `patch`,
  `route`, `api_route`) — they match `@patch` from `unittest.mock`
  and any other bare decorator;
  (c) gate the entire signal behind `--resource-boundary` (opt-in,
  not default) — a route decorator is not evidence that an agent is
  involved.

**Verification (acceptance tests D and E):**

- Flask tutorial at defaults → 0 findings ✅
- Flask tutorial with `--resource-boundary` → `DATABASE-MUTATE`
  finding at the INSERT line ✅
- Custom router `org_router.get` with `--resource-boundary` → still
  resolves (qualified form matches) ✅
- `@patch` from `unittest.mock` at defaults → 0 findings ✅
- `@patch` from `unittest.mock` with `--resource-boundary` → still 0
  findings (bare `@patch` is never in `resource_boundary_decorators`) ✅

Tests: `tests/test_resource_boundary.py` — 9 tests including
`test_resource_boundary_off_at_defaults` and
`test_patch_from_unittest_mock_not_matched`.

### Recognised frameworks per language

| Language | Frameworks recognised | Status |
|---|---|---|
| Python | FastAPI (app/router), Flask (app/bp/Blueprint), custom routers (org_router.get) | Supported (opt-in via `--resource-boundary`) |
| TypeScript | Express, Fastify, Koa, Next.js route handlers | Not yet implemented |
| Go | net/http HandlerFunc, chi, gin, echo | Not yet implemented |

### Precision on web applications

**Unmeasured.** The corpus is 25 agent frameworks. There is no measured
precision on web application code. The five control repos at zero
production-tier findings is a precision result for non-agent libraries,
not evidence that the scanner behaves well when route handlers are entry
points. FastAPI (18 example-tier) and Flask (1 example-tier) findings
are correct — tutorial route handlers with unguarded sinks — but they
do not constitute a precision measurement on production web applications.

Do not claim web-application coverage beyond what the fixtures
demonstrate. State it as supported entry points, not a supported use case.
