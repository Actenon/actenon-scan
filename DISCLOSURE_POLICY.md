# Disclosure and Review Policy

## Scope

This policy applies to:

- Maintainer-requested scans (via [SCAN_ME.md](SCAN_ME.md))
- Independently identified findings
- Public corpus research (published in [docs/CORPUS_STUDY.md](docs/CORPUS_STUDY.md))
- Published Community-Requested Scans (in [community-scans/](community-scans/))

## Candidate versus confirmed

Scanner output is a **candidate finding**, not a confirmed vulnerability. Every finding carries one of the following statuses:

| Status | Meaning |
|--------|---------|
| `candidate` | Scanner detected a potential issue. Not yet reviewed by a human. |
| `actenon_reviewed` | An Actenon reviewer has manually inspected the code path and confirmed the scanner's detection is structurally correct. This is NOT independent security verification — it means the scanner's analysis is sound, not that the finding is exploitable. |
| `maintainer_confirmed` | The repository maintainer has confirmed the finding represents a real risk in their codebase. |
| `disputed` | The maintainer has disputed the finding. The dispute is recorded with evidence. |
| `false_positive` | The finding was confirmed as incorrect (e.g., a guard exists outside the analysed scope, the sink is not model-controlled, or the detection logic was wrong). |
| `guard_outside_scope` | A dominating guard exists but was not visible to the scanner (e.g., in middleware, a decorator on a parent class, or a framework-level interceptor). The finding is not a false positive, but the scanner's analysis is incomplete. |
| `accepted_risk` | The maintainer has acknowledged the finding and decided not to fix it. The finding remains visible. |
| `fixed` | The finding has been resolved in the codebase. |

"Actenon reviewed" is **not** equivalent to independent confirmation. It means the scanner's analysis is structurally correct — the sink exists, the path is reachable, and no guard was found on the analysed path. It does not establish that an attacker can exploit the finding.

## Private-first process

For requested scans:

0. **Before drafting, check public databases.** Query NVD, OSV, and GitHub
   Security Advisories for the affected project. Record what was checked and
   the result. If the finding corresponds to a known CVE, it is a
   **rediscovery**, not a novel finding — the draft must say so, link the CVE,
   and state that no disclosure is required. Never characterise a rediscovery
   as novel.
1. **Unsent drafts are never committed to this repository.** Draft reports
   are stored locally in `disclosures/drafts/` (which is in `.gitignore`).
   A draft committed to a public repository is a disclosure, not a draft.
2. **Where a project has no private channel** (no SECURITY.md, private
   vulnerability reporting disabled), the public first contact carries **no
   technical detail** — only a request for a private contact route. Technical
   detail (file, line, exploit path) is shared only after a private channel
   is established.
3. **Findings are delivered privately first.** The maintainer receives the full report before any publication decision.
4. **Reproduction evidence** is included: the exact commit, scanner version, command, and output.
5. **Right of reply.** The maintainer may identify configuration, guards, or architecture outside the analysed scope that the scanner could not see.
6. **Corrections.** The report is corrected where evidence supports correction. False positives are removed. Guard-outside-scope findings are reclassified.
7. **No automatic publication.** The report is not published without explicit consent.

## Disclosure window

For independently identified findings. Requested scans are unaffected: they
are published only with the maintainer's consent, however much time passes.

- **Day 0** is the day we first contact the maintainer, or the day we ask for
  a private contact if the project has no private channel.
- **If the maintainer replies with a private channel**, the 90 days restart on
  the day we send the technical details. If nobody replies, Day 0 stays at
  first contact.
- **Day 14: acknowledgement check.** If nobody has replied, we follow up once
  and look for another contact route.
- **Day 90: backstop.** We may publish the finding from day 90, fixed or not.
  We may publish earlier if a fix is released or the maintainer agrees, and
  later if we agree an extension.
- **If it is not fixed when we publish**, we include no working exploit
  payload.

The candidate-versus-confirmed and language rules in this policy still apply
to anything published.

## Publication consent

For requested scans:

- **Named publication** requires explicit consent from the maintainer.
- Publication is **not required** to receive the review. A maintainer may choose private-only.
- The maintainer may choose: **private** (report delivered, not published), **anonymised** (published without repo name), or **named** (published with full attribution).
- Publication status is recorded in the scan report.
- Findings may be updated with corrections and resolution status after publication.

## Disputes

- A maintainer may dispute any finding by responding to the report or opening an issue.
- Disputes should include: the finding ID, the reason for dispute, and any evidence (guards, architecture, configuration).
- Disputed findings are marked `disputed` in the report and on the scoreboard.
- Corrections are published when evidence supports them.
- Historical changes are recorded: the original finding, the dispute, and the correction are all visible.

## Language rules

In all Actenon Scan documentation, reports, and communications:

- **Do not** use "vulnerability" without supporting evidence. A scanner candidate is a "finding" or "candidate finding."
- **Do not** use CVE language unless a CVE has been assigned.
- **Do not** use "secure" as a binary certification. The absence of findings does not mean the codebase is secure.
- **Do not** use "passed" to mean absence of risk. A clean scan means no supported consequential-action paths were identified — not that the codebase is safe.
- **Do not** use public shaming language. Findings are technical observations, not moral judgments.

## Research

Aggregate corpus research may be published without seeking permission from every repository when based on public code, but:

- Repository-specific claims must be reproducible (exact commit, scanner version, command).
- Uncertainty must be stated.
- Candidate findings must not be presented as confirmed.
- Corrections must be published when errors are found.
- Maintainers must have an accessible response route (issue, email, or discussion).
