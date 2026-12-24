# Security remediation: dead-region guards (F1)

This remediation addresses F1 from the 2026-12-16 Actenon red-team assessment.
The vulnerable source was verified at
`1479f1044acdb11e0895d366faad63f2ceb86511` (Scan 1.6.0). The remediation
branch is based on the current `main` tip `b421c5f53c9e2015b49bee67f5631a8482ad658b`.

## Finding and fix

The guard dominance check could count an authorization call in code that
cannot execute. That let a dead guard suppress a real finding. The check now
excludes statically unexecuted regions, including short-circuited boolean
operands, unselected constant branches and conditional-expression arms,
`while False`, empty literal or `range()` loops, and comprehension expressions
that are never evaluated. Reachable constant branches remain valid guards.
Region membership is based on AST node identity rather than source line.

`tests/test_dead_guard_regions.py` covers ten dead-region cases and six
reachable controls. Against the pinned vulnerable source, all ten dead-region
cases failed as expected while all six reachable controls passed.

## Validation

- Pinned baseline suite: 1,616 passed, 12 skipped, 4 xfailed; 89 subtests
  passed.
- Remediated suite: 1,632 passed, 12 skipped, 4 xfailed; 89 subtests passed.
- `compileall` and `git diff --check` passed.
- Ruff was not installed in the Scan test environment.
- The PR-template self-scan reports two consequential capabilities on both
  the pinned tree and the remediation tree; this remediation did not increase
  that count.

This change does not alter benchmark fixtures or the ShipGuard BDE engine,
branch, or holdout protocol.
