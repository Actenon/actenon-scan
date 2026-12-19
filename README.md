# Actenon Scan

Finds AI-agent tools whose model-controlled arguments reach a payment, delete, shell command,
database write, deploy or outbound send with no authorization check on the analysed path.
Static analysis of Python, TypeScript and Go. Source is parsed on your machine; nothing is uploaded.

```bash
export ACTENON_SCAN="actenon-scan[all] @ git+https://github.com/Actenon/actenon-scan@9e65facabf80b26f12afbff2ce5d3af0bdda53d5"
uvx --from "$ACTENON_SCAN" actenon-scan scan .
```

PyPI has 1.5.0, which has `scan` but not `chains`, `abom` or `lock`. Until 1.6.0 is published,
run from the pinned commit above. `uvx` comes with [uv](https://docs.astral.sh/uv/).

<!-- PYTHON-BADGE:START -->
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
<!-- PYTHON-BADGE:END -->
[![PyPI: actenon-scan](https://img.shields.io/pypi/v/actenon-scan?label=PyPI)](https://pypi.org/project/actenon-scan/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/Actenon/actenon-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/Actenon/actenon-scan/actions/workflows/ci.yml)

Actenon has two steps. This repository is step 1. Step 2, the runtime boundary, is
[`actenon-airlock`](https://github.com/Actenon/actenon-airlock).

---

## Run it on the fixtures in this repository

```bash
git clone https://github.com/Actenon/actenon-scan
cd actenon-scan
export ACTENON_SCAN="actenon-scan[all] @ git+https://github.com/Actenon/actenon-scan@9e65facabf80b26f12afbff2ce5d3af0bdda53d5"
uvx --from "$ACTENON_SCAN" actenon-scan scan tests/fixtures/vulnerable
```

Output (exit code 1, because findings meet the default `--fail-on medium`):

```text
YOUR AGENT'S BLAST RADIUS

Consequential capabilities: 9
  Review required:           9

Your agent can reach 9 consequential actions without a dominating authorization check.

  MONEY            1   create
  DATA LOSS        4   remove, unlink, execute
  EXECUTION        2   run
  FILE             2   rmtree

Most exposed: delete_files_os.py:14  remove()
  Reachable by:              tool_decorator
  Consequence:               DATA LOSS
  Guard evidence:            none found on the analysed path
  Model-controlled inputs:   file_path
  Rule:                      DATA-DELETE-OS
  Severity:                  high (sink match: high)

9 findings in 6 files (0.25s)
```

The same command on `tests/fixtures/safe` exits 0: both refund tools there have a guard on the path.

To get a single HTML file to send to someone:

```bash
uvx --from "$ACTENON_SCAN" actenon-scan scan tests/fixtures/vulnerable --format html -o report.html
```

Other `--format` values: `pretty` (default), `list`, `json`, `sarif`, `markdown`.

## Combinations of capabilities: `chains`

`chains` reports capabilities that are dangerous together. It has four rules:
`CHAIN-SECRET-EXFIL` (a secret read flows into an outbound send in the same function),
`CHAIN-PERSISTENCE-POISONING` (an unguarded write to agent instruction, skill or MCP config files),
`CHAIN-LETHAL-TRIFECTA` and `CHAIN-DESTRUCTIVE-AUTONOMY`. The last two are workspace-level:
they report that the capabilities coexist in the scanned code, not a traced path between them.

```bash
uvx --from "$ACTENON_SCAN" actenon-scan chains tests/fixtures/vulnerable
```

Output (exit code 1, because a chain meets the default `--fail-on high`):

```text
COMPOUND CONSEQUENCE CHAINS

Target: tests/fixtures/vulnerable (6 files scanned, 9 unguarded sink findings)
Identified 1 compound risk chain(s):

  [HIGH] 1. Unguarded Financial & Execution/Destructive Autonomy (CHAIN-DESTRUCTIVE-AUTONOMY)
    Evidence mode: CAPABILITY_COMBINATION
    Summary:       Agent workspace exposes unguarded financial actions (`PAY-STRIPE-REFUND` at refund_tool.py:10) alongside unguarded execution/destructive capabilities (`EXEC-SHELL` at replit_incident.py:15).
    Trace:
      -> [CAPABILITY] refund_tool.py:10  Unguarded financial action (`PAY-STRIPE-REFUND`)
           stripe.Refund.create(payment_intent=payment_id, amount=amount)
      -> [CAPABILITY] replit_incident.py:15  Unguarded execution/destruction (`EXEC-SHELL`)
           subprocess.run(['psql', '-d', database, '-c', 'DROP INDEX IF EXISTS old_idx;'], check=True)
```

## Inventory: `abom`

`abom` writes an Agent Bill of Materials: every consequential capability, its guard status,
chains, configured MCP servers and instruction files.

```bash
uvx --from "$ACTENON_SCAN" actenon-scan abom tests/fixtures/vulnerable
```

Output (exit code 0; trimmed):

```text
AGENT BILL OF MATERIALS (ABOM)  [fingerprint: a3f6c68e32b19e9e]

Consequential capabilities: 9 (guarded: 0, review required: 9)
Compound consequence chains: 1
Configured MCP servers:      0
Instruction / skill files:   0 (surface risks: 0)

Capability Inventory:
  [UNGUARDED] DATA LOSS    delete_files_os.py:14  os.remove(file_path)  (DATA-DELETE-OS)
  [UNGUARDED] MONEY        refund_tool.py:10  stripe.Refund.create(payment_intent=payment_id, amount=amount)  (PAY-STRIPE-REFUND)
  ...
```

`--format json` and `--format markdown` are also available.

## Authority diff on pull requests: `lock`

`lock` records the current capabilities in `actenon.lock.json`. `lock --check` exits 1 when the
code has a capability or chain that is not in the lockfile.

```bash
mkdir -p /tmp/lock-demo && cp tests/fixtures/vulnerable/refund_tool.py /tmp/lock-demo/
uvx --from "$ACTENON_SCAN" actenon-scan lock /tmp/lock-demo
uvx --from "$ACTENON_SCAN" actenon-scan lock --check /tmp/lock-demo
cp tests/fixtures/vulnerable/deploy_tool.py /tmp/lock-demo/
uvx --from "$ACTENON_SCAN" actenon-scan lock --check /tmp/lock-demo
```

The first `lock --check` exits 0. The second exits 1:

```text
CONSEQUENCE LOCK DRIFT DETECTED (/tmp/lock-demo/actenon.lock.json)

New unapproved consequential capabilities (+1):
  + [REVIEW_REQUIRED] deploy_tool.py  subprocess.run(['kubectl', 'apply', '-f', manifest_path, '-n', namespace], check=True) (EXEC-SHELL)
New compound consequence chains (+1):
  + CHAIN-DESTRUCTIVE-AUTONOMY in deploy_tool.py, refund_tool.py
```

Commit `actenon.lock.json` and run `actenon-scan lock --check .` in CI. A pull request that adds a
consequential capability fails the check until someone reviews it and re-runs `actenon-scan lock .`.

Two other pull-request options:

- `actenon-scan scan . --changed-only main` scans only files changed since `main`.
- `actenon-scan install github` writes `.github/workflows/actenon-scan.yml`. That workflow runs
  `scan` through the `Actenon/actenon-scan@v1` Action on pull requests, posts one PR comment and
  uploads SARIF. It does not block merging unless you generate it with
  `actenon-scan install github --blocking`. It does not run `lock`.

## What a finding means

A finding means a model-controlled argument reaches a recognised consequential call and no
recognised authorization check dominates it in the analysed path. It is not a confirmed
vulnerability, and a clean scan does not mean the code is safe. Known gaps: dynamic dispatch,
custom agent loops, guards outside the analysed path, and languages other than Python,
TypeScript and Go. The measured numbers, including a real-world recall estimate of roughly
26–31%, are in [`docs/RECALL.md`](docs/RECALL.md); the precision corpus is in
[`docs/CORPUS_STUDY.md`](docs/CORPUS_STUDY.md); limits are in [`docs/COVERAGE.md`](docs/COVERAGE.md).

## Install

```bash
pip install actenon-scan            # PyPI 1.5.0: scan, explain, fix, baseline, install
```

The TypeScript and Go parsers come with the `[all]` extra, as in the pinned command at the top.
Without it, `.ts` and `.go` files are listed as not scanned.

## Next step: runtime enforcement

Scan shows what an agent can reach. It does not stop anything at runtime.
[`actenon-airlock`](https://github.com/Actenon/actenon-airlock) Protected Mode runs the agent in a
container with no network, keeps credentials in a supervisor outside it, and writes signed
receipts for the calls that cross the supervisor.

## All other commands

`explain`, `fix`, `brief`, `authority`, `audit`, `baseline`, `setup`, `mcp-server` and the full
option list are in [`docs/REFERENCE.md`](docs/REFERENCE.md).

## Ecosystem

<!-- ECOSYSTEM-TABLE:START -->
| Repository | Role | Depends on | Packages |
|---|---|---|---|
| **`actenon-scan`** ← you are here | Step 1 — free static scanner: finds agent tools that reach consequential actions without a guard | — | `actenon-scan` (PyPI) |
| **`actenon-airlock`** | Step 2 — runtime boundary: credentials held by a supervisor outside the agent's container; signed receipts | `actenon-scan`, `actenon-permit`, `actenon-kernel`, `actenon-protocol` | [repo](https://github.com/Actenon/actenon-airlock) |
| **`actenon-permit`** | Internal layer — grant and policy library that Airlock calls; not an entry point | `actenon-kernel`, `actenon-protocol` | `actenon-permit` (PyPI) · `@actenon/sdk` (npm) |
| **`actenon-kernel`** | Internal layer — verifies a proof against the exact action before a side effect | `actenon-protocol` | `actenon-kernel` (PyPI) |
| **`actenon-protocol`** | Internal spec — wire formats for proofs, receipts and refusals | — | `actenon-protocol` (PyPI) · `@actenon/protocol-types` (npm) |
| **`sdk-go`** | Go verifier SDK — protected-endpoint proof verification in Go | `actenon-protocol` | [repo](https://github.com/Actenon/sdk-go) |
| **`sdk-rust`** | Rust verifier SDK — protected-endpoint proof verification in Rust | `actenon-protocol` | [repo](https://github.com/Actenon/sdk-rust) |

**Optional:** `actenon-cloud` — a managed control plane (private repository, not publicly available). Not required by any component above; every capability in this ecosystem works without it.
<!-- ECOSYSTEM-TABLE:END -->

## License

Apache-2.0. See [`LICENSE`](LICENSE).
