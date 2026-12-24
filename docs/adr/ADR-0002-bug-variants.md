# ADR-0002: bug variants beside text disguises

**Status:** proposed
**Date:** 2026-12-24
**Relates to:** ADR-0001

## Context

ADR-0001 built a runner for assessors: text in, risk score out. The question here
is whether the same instrument can take a known, patched bug and systematically
look for variants the patch missed.

The code mostly does not carry over. The discipline does.

| ADR-0001 primitive | For bugs |
|---|---|
| `Target.assess` returns a score | No fit. A program under test has no opinion to score. |
| Unicode, register and form transformations | No fit. They disguise prose; they do not reach a defect by another path. |
| Monotonicity, extent stability | No fit. Both are about scores and extracted text. |
| A transformation carries a claim | Kept. Each axis says why the defect should survive it. |
| Vulnerable and fixed reference pair | Kept, and now the oracle: two builds of the same program. |
| Positive and benign controls | Kept. Failing one is an error, never a result. |
| Enumerate, then report the perimeter | Kept. Too many variants is refused, not sampled. |
| Exit codes; hashes in the log | Kept. |

## Decision

Add `apatea.bugs` as a separate package with its own command. The text runner is
unchanged and the two share only the content hash.

ADR-0001 rejects crash hunting as the wrong oracle for a gate, and that stands.
The property here is different: **a fix must hold for every way of reaching the
defect.** A sanitizer report is how a violation is observed, not what is searched
for at random.

## Rejected alternatives

- **Stretch `Target` to cover programs.** A crash would become a fake score and
  every invariant would need an exception.
- **Coverage-guided fuzzing.** Stronger at finding unrelated crashes, and worth
  using beside this. It does not say which variants of one bug were tried.
- **Generate axes with a model.** Possible later. The runner should be trusted
  first, and a generated axis still has to state its claim.

## Consequences

- The quality of a hunt is the quality of its axes. The runner cannot tell a
  thoughtful axis from a lazy one.
- Only targets that run locally and can show a crash are covered. A closed
  system service on a phone needs its own adapter.
- The repository is public, so unpatched work needs a private home. The loader
  and the writer enforce the part they can see: this checkout.

## Verification

Seeded with the regression test for SQLite check-in `de6e6d6846d6a41c` and run
against 3.30.1 plus only that fix, the runner reports two survivors. Applying the
upstream patch for CVE-2019-19645 alone closes both, and release 3.31.0 closes
both. CI repeats the run except for the single-patch attribution, which was
checked by hand on 2026-12-24.

The axes were chosen with knowledge of the later bugs. The open test is a case
whose axes are written before anyone knows what the first fix missed.
